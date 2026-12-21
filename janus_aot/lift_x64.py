"""Clean-room x86-64 (PE32+ AMD64) ring-0 basic-block-to-C lifter for JANUS-AOT.

Lifts 64-bit Windows kernel drivers (`.sys` PE32+ Machine 0x8664) into readable,
deterministic, freestanding portable C with:
  - `.pdata` `RUNTIME_FUNCTION` boundary-aware fixed-point recursive descent
  - Relative jump-table target discovery inside each `.pdata` function range
  - Full 16-register x86-64 semantics including automatic 32-bit zero-extension
  - RIP-relative memory addressing, 64-bit RFLAGS, and `unsigned __int128`/`__int128` 64-bit mul/div
  - Direct Ring-0 Port I/O (`in`/`out`/`rep ins*`/`rep outs*`), string ops, and `lock` atomics
  - `JANUS_NOINLINE` per-block functions + `JANUS_MUSTTAIL` dispatch (fast `-O2`, zero stack growth)
  - Fail-closed strict lifting (`strict=True`) and fail-closed runtime indirect dispatch

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import capstone
from capstone import x86 as X

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


REG64_MAP = {
    X.X86_REG_RAX: 0, X.X86_REG_RCX: 1, X.X86_REG_RDX: 2, X.X86_REG_RBX: 3,
    X.X86_REG_RSP: 4, X.X86_REG_RBP: 5, X.X86_REG_RSI: 6, X.X86_REG_RDI: 7,
    X.X86_REG_R8: 8,  X.X86_REG_R9: 9,  X.X86_REG_R10: 10, X.X86_REG_R11: 11,
    X.X86_REG_R12: 12, X.X86_REG_R13: 13, X.X86_REG_R14: 14, X.X86_REG_R15: 15,
}
REG32_MAP = {
    X.X86_REG_EAX: 0, X.X86_REG_ECX: 1, X.X86_REG_EDX: 2, X.X86_REG_EBX: 3,
    X.X86_REG_ESP: 4, X.X86_REG_EBP: 5, X.X86_REG_ESI: 6, X.X86_REG_EDI: 7,
    X.X86_REG_R8D: 8, X.X86_REG_R9D: 9, X.X86_REG_R10D: 10, X.X86_REG_R11D: 11,
    X.X86_REG_R12D: 12, X.X86_REG_R13D: 13, X.X86_REG_R14D: 14, X.X86_REG_R15D: 15,
}
REG16_MAP = {
    X.X86_REG_AX: 0, X.X86_REG_CX: 1, X.X86_REG_DX: 2, X.X86_REG_BX: 3,
    X.X86_REG_SP: 4, X.X86_REG_BP: 5, X.X86_REG_SI: 6, X.X86_REG_DI: 7,
    X.X86_REG_R8W: 8, X.X86_REG_R9W: 9, X.X86_REG_R10W: 10, X.X86_REG_R11W: 11,
    X.X86_REG_R12W: 12, X.X86_REG_R13W: 13, X.X86_REG_R14W: 14, X.X86_REG_R15W: 15,
}
REG8L_MAP = {
    X.X86_REG_AL: 0, X.X86_REG_CL: 1, X.X86_REG_DL: 2, X.X86_REG_BL: 3,
    X.X86_REG_SPL: 4, X.X86_REG_BPL: 5, X.X86_REG_SIL: 6, X.X86_REG_DIL: 7,
    X.X86_REG_R8B: 8, X.X86_REG_R9B: 9, X.X86_REG_R10B: 10, X.X86_REG_R11B: 11,
    X.X86_REG_R12B: 12, X.X86_REG_R13B: 13, X.X86_REG_R14B: 14, X.X86_REG_R15B: 15,
}
REG8H_MAP = {
    X.X86_REG_AH: 0, X.X86_REG_CH: 1, X.X86_REG_DH: 2, X.X86_REG_BH: 3,
}
SEG_REGS = {
    X.X86_REG_CS, X.X86_REG_DS, X.X86_REG_ES, X.X86_REG_FS, X.X86_REG_GS, X.X86_REG_SS,
}
XMM_REG_MAP = {
    getattr(X, f"X86_REG_XMM{i}"): i for i in range(16) if hasattr(X, f"X86_REG_XMM{i}")
}
YMM_REG_MAP = {
    getattr(X, f"X86_REG_YMM{i}"): i for i in range(16) if hasattr(X, f"X86_REG_YMM{i}")
}
ST_REG_MAP = {
    getattr(X, f"X86_REG_ST{i}"): i for i in range(8) if hasattr(X, f"X86_REG_ST{i}")
}

_X64_SSE_HELPERS = r'''#ifndef JANUS_X64_SSE_HELPERS_DEFINED
#define JANUS_X64_SSE_HELPERS_DEFINED 1
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_X64_UNUSED __attribute__((unused))
#else
#define JANUS_X64_UNUSED
#endif
#define janus_x64_xmm_lo (c->fp_xmm_lo)
#define janus_x64_xmm_hi (c->fp_xmm_hi)
#define janus_x64_ymm_hi_lo (c->fp_ymm_hi_lo)
#define janus_x64_ymm_hi_hi (c->fp_ymm_hi_hi)
#define janus_x64_st (c->fp_st)
#define janus_x64_st_top (c->fp_st_top)
#define janus_x64_fsw (c->fp_fsw)
#define janus_x64_fcw (c->fp_fcw)

/* CVT uses default nearest-even; CVTT truncates. No out-of-range C casts. */
static JANUS_X64_UNUSED uint64_t x64_cvt_int(janus_x64_cpu_t *c, double v, int bits, int truncate) {
    const double bound = bits == 64 ? 0x1p63 : 0x1p31;
    if (v >= -0x1p63 && v < 0x1p63) {
        int64_t n = (int64_t)v;
        double rem = v - (double)n;
        if (!truncate && (rem > 0.5 || (rem == 0.5 && (n & 1)))) ++n;
        if (!truncate && (rem < -0.5 || (rem == -0.5 && (n & 1)))) --n;
        if ((double)n >= -bound && (double)n < bound) {
            if (rem != 0.0) c->mxcsr_flags |= 32u;
            return (uint64_t)n;
        }
    }
    c->mxcsr_flags |= 1u;
    return 1ull << (bits - 1);
}
#ifdef JANUS_X64_THREAD_LOCAL
#define JANUS_X64_TLS _Thread_local
#else
#define JANUS_X64_TLS
#endif
#ifdef JANUS_X64_SHARDED_DECL
extern JANUS_X64_TLS uint64_t janus_x64_fs_base;
extern JANUS_X64_TLS uint64_t janus_x64_gs_base;
#else
#ifdef JANUS_X64_SHARDED_DEF
JANUS_X64_TLS uint64_t janus_x64_fs_base = 0ull;
JANUS_X64_TLS uint64_t janus_x64_gs_base = 0ull;
#else
static JANUS_X64_UNUSED JANUS_X64_TLS uint64_t janus_x64_fs_base = 0ull;
static JANUS_X64_UNUSED JANUS_X64_TLS uint64_t janus_x64_gs_base = 0ull;
#endif
#endif
#ifdef JANUS_X64_ATOMIC_LOCK
#ifdef JANUS_X64_SHARDED_DECL
extern volatile int janus_x64_global_lock;
#elif defined(JANUS_X64_SHARDED_DEF)
volatile int janus_x64_global_lock = 0;
#else
static JANUS_X64_UNUSED volatile int janus_x64_global_lock = 0;
#endif
static JANUS_X64_UNUSED inline void janus_x64_lock_acquire(void) {
    while (__atomic_test_and_set(&janus_x64_global_lock, __ATOMIC_ACQUIRE)) {}
}
static JANUS_X64_UNUSED inline void janus_x64_lock_release(void) {
    __atomic_clear(&janus_x64_global_lock, __ATOMIC_RELEASE);
}
#define JANUS_X64_LOCK_ACQUIRE() janus_x64_lock_acquire()
#define JANUS_X64_LOCK_RELEASE() janus_x64_lock_release()
#define JANUS_X64_FENCE() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#else
#define JANUS_X64_LOCK_ACQUIRE() ((void)0)
#define JANUS_X64_LOCK_RELEASE() ((void)0)
#define JANUS_X64_FENCE() ((void)0)
#endif
static JANUS_X64_UNUSED float x64_u32_f32(uint32_t u) { union { float f; uint32_t u; } _v; _v.u = u; return _v.f; }
static JANUS_X64_UNUSED uint32_t x64_f32_u32(float f) { union { float f; uint32_t u; } _v; _v.f = f; return _v.u; }
static JANUS_X64_UNUSED double x64_u64_f64(uint64_t u) { union { double d; uint64_t u; } _v; _v.u = u; return _v.d; }
static JANUS_X64_UNUSED uint64_t x64_f64_u64(double d) { union { double d; uint64_t u; } _v; _v.d = d; return _v.u; }
static JANUS_X64_UNUSED float x64_sqrt_f32(float x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrtf(x);
#else
    if (x <= 0.0f) return 0.0f; float g = x; for (int i = 0; i < 16; ++i) g = 0.5f * (g + x / g); return g;
#endif
}
static JANUS_X64_UNUSED double x64_sqrt_f64(double x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrt(x);
#else
    if (x <= 0.0) return 0.0; double g = x; for (int i = 0; i < 24; ++i) g = 0.5 * (g + x / g); return g;
#endif
}
static JANUS_X64_UNUSED void x64_ucomi_flags(janus_x64_cpu_t *c, double a, double b) {
    c->rflags &= ~(uint64_t)(X86_ZF | X86_PF | X86_CF | X86_OF | X86_SF | X86_AF);
    if (a != a || b != b) {
        c->rflags |= (X86_ZF | X86_PF | X86_CF);
    } else if (a == b) {
        c->rflags |= X86_ZF;
    } else if (a < b) {
        c->rflags |= X86_CF;
    }
}
#define x64_xmm_r32(...) x64_xmm_r32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED uint32_t x64_xmm_r32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane) {
    uint64_t w = (lane < 2u) ? janus_x64_xmm_lo[i & 15u] : janus_x64_xmm_hi[i & 15u];
    return (uint32_t)(w >> ((lane & 1u) * 32u));
}
#define x64_xmm_w32(...) x64_xmm_w32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_xmm_w32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane, uint32_t v) {
    uint64_t *p = (lane < 2u) ? &janus_x64_xmm_lo[i & 15u] : &janus_x64_xmm_hi[i & 15u];
    unsigned sh = (lane & 1u) * 32u;
    *p = (*p & ~(0xFFFFFFFFull << sh)) | ((uint64_t)v << sh);
}
#define x64_ymm_r32(...) x64_ymm_r32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED uint32_t x64_ymm_r32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane) {
    unsigned r = i & 15u;
    uint64_t w = (lane < 2u) ? janus_x64_xmm_lo[r] :
                 (lane < 4u) ? janus_x64_xmm_hi[r] :
                 (lane < 6u) ? janus_x64_ymm_hi_lo[r] : janus_x64_ymm_hi_hi[r];
    return (uint32_t)(w >> ((lane & 1u) * 32u));
}
#define x64_ymm_w32(...) x64_ymm_w32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_ymm_w32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane, uint32_t v) {
    unsigned r = i & 15u;
    uint64_t *p = (lane < 2u) ? &janus_x64_xmm_lo[r] :
                  (lane < 4u) ? &janus_x64_xmm_hi[r] :
                  (lane < 6u) ? &janus_x64_ymm_hi_lo[r] : &janus_x64_ymm_hi_hi[r];
    unsigned sh = (lane & 1u) * 32u;
    *p = (*p & ~(0xFFFFFFFFull << sh)) | ((uint64_t)v << sh);
}
#define x64_ymm_r64(...) x64_ymm_r64_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED uint64_t x64_ymm_r64_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane) {
    unsigned r = i & 15u;
    if (lane == 0u) return janus_x64_xmm_lo[r];
    if (lane == 1u) return janus_x64_xmm_hi[r];
    if (lane == 2u) return janus_x64_ymm_hi_lo[r];
    return janus_x64_ymm_hi_hi[r];
}
#define x64_ymm_w64(...) x64_ymm_w64_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_ymm_w64_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane, uint64_t v) {
    unsigned r = i & 15u;
    if (lane == 0u) janus_x64_xmm_lo[r] = v;
    else if (lane == 1u) janus_x64_xmm_hi[r] = v;
    else if (lane == 2u) janus_x64_ymm_hi_lo[r] = v;
    else janus_x64_ymm_hi_hi[r] = v;
}
#define x64_f87_push(...) x64_f87_push_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_f87_push_ctx(janus_x64_cpu_t *c, double v) {
    janus_x64_st_top = (janus_x64_st_top - 1u) & 7u;
    janus_x64_st[janus_x64_st_top] = v;
}
#define x64_f87_pop() x64_f87_pop_ctx(c)
static JANUS_X64_UNUSED double x64_f87_pop_ctx(janus_x64_cpu_t *c) {
    double v = janus_x64_st[janus_x64_st_top & 7u];
    janus_x64_st_top = (janus_x64_st_top + 1u) & 7u;
    return v;
}
#define x64_f87_reg(...) x64_f87_reg_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED double *x64_f87_reg_ctx(janus_x64_cpu_t *c, unsigned idx) {
    return &janus_x64_st[(janus_x64_st_top + idx) & 7u];
}
static JANUS_X64_UNUSED uint32_t x64_f16_to_f32_bits(uint16_t h) {
    uint32_t sign = ((uint32_t)(h & 0x8000u)) << 16;
    uint32_t exp = (uint32_t)((h >> 10) & 0x1Fu);
    uint32_t mant = (uint32_t)(h & 0x03FFu);
    if (exp == 0u) {
        if (mant == 0u) return sign;
        exp = 1u;
        while ((mant & 0x0400u) == 0u) { mant <<= 1; exp--; }
        mant &= 0x03FFu;
        return sign | ((exp + 112u) << 23) | (mant << 13);
    }
    if (exp == 31u) return sign | 0x7F800000u | (mant << 13);
    return sign | ((exp + 112u) << 23) | (mant << 13);
}
static JANUS_X64_UNUSED uint16_t x64_f32_to_f16_bits(uint32_t u) {
    uint16_t sign = (uint16_t)((u >> 16) & 0x8000u);
    int32_t exp = (int32_t)((u >> 23) & 0xFFu) - 127 + 15;
    uint32_t mant = u & 0x007FFFFFu;
    if (exp <= 0) {
        if (exp < -10) return sign;
        mant |= 0x00800000u;
        uint32_t sh = (uint32_t)(14 - exp);
        uint32_t r = (mant + (1u << (sh - 1u))) >> sh;
        return (uint16_t)(sign | (r & 0x03FFu));
    }
    if (exp >= 31) return (uint16_t)(sign | 0x7C00u | (mant ? 0x0200u : 0u));
    uint32_t h = ((uint32_t)exp << 10) | ((mant + 0x00001000u) >> 13);
    return (uint16_t)(sign | (h & 0x7FFFu));
}
static JANUS_X64_UNUSED double x64_f80_to_f64(uint64_t mant, uint16_t se) {
    uint64_t sign = ((uint64_t)(se >> 15) & 1ull) << 63;
    int exp80 = (int)(se & 0x7FFFu);
    if (exp80 == 0 && mant == 0ull) return x64_u64_f64(sign);
    if (exp80 == 0x7FFF) {
        uint64_t frac = (mant & 0x7FFFFFFFFFFFFFFFull) ? 0x0008000000000000ull : 0ull;
        return x64_u64_f64(sign | 0x7FF0000000000000ull | frac);
    }
    int exp64 = exp80 - 16383 + 1023;
    if (exp64 <= 0) return x64_u64_f64(sign);
    if (exp64 >= 2047) return x64_u64_f64(sign | 0x7FF0000000000000ull);
    uint64_t frac = (mant >> 11) & 0x000FFFFFFFFFFFFFull;
    if ((mant & 0x7FFull) > 0x400ull || ((mant & 0x7FFull) == 0x400ull && (frac & 1ull))) {
        frac++;
        if (frac == 0x0010000000000000ull) { frac = 0ull; exp64++; }
    }
    return x64_u64_f64(sign | ((uint64_t)(exp64 & 0x7FF) << 52) | frac);
}
static JANUS_X64_UNUSED void x64_f64_to_f80(double d, uint64_t *out_mant, uint16_t *out_se) {
    uint64_t bits = x64_f64_u64(d);
    uint16_t sign = (uint16_t)((bits >> 63) & 1ull) << 15;
    int exp64 = (int)((bits >> 52) & 0x7FFull);
    uint64_t frac = bits & 0x000FFFFFFFFFFFFFull;
    if (exp64 == 0 && frac == 0ull) { *out_mant = 0ull; *out_se = sign; return; }
    if (exp64 == 0x7FF) {
        *out_se = (uint16_t)(sign | 0x7FFFu);
        *out_mant = 0x8000000000000000ull | (frac << 11);
        return;
    }
    int exp80 = exp64 - 1023 + 16383;
    *out_se = (uint16_t)(sign | (uint16_t)(exp80 & 0x7FFF));
    *out_mant = 0x8000000000000000ull | (frac << 11);
}
#endif /* JANUS_X64_SSE_HELPERS_DEFINED */
'''

_X64_FALLBACK_INTERP_C = r'''#ifndef JANUS_X64_FALLBACK_INTERP_DEFINED
#define JANUS_X64_FALLBACK_INTERP_DEFINED 1
#ifdef JANUS_X64_SHARDED_DEF
uint64_t janus_x64_fallback_hits = 0ull;
uint64_t janus_x64_fallback_insns = 0ull;
uint64_t janus_x64_last_fallback_va = 0ull;
uint64_t janus_x64_fallback_budget = 65536ull;
int janus_x64_fallback_budget_exceeded = 0;
#else
static JANUS_X64_UNUSED uint64_t janus_x64_fallback_hits = 0ull;
static JANUS_X64_UNUSED uint64_t janus_x64_fallback_insns = 0ull;
static JANUS_X64_UNUSED uint64_t janus_x64_last_fallback_va = 0ull;
static JANUS_X64_UNUSED uint64_t janus_x64_fallback_budget = 65536ull;
static JANUS_X64_UNUSED int janus_x64_fallback_budget_exceeded = 0;
#endif

static JANUS_X64_UNUSED uint64_t _fb_r_get(const janus_x64_cpu_t *c, unsigned reg, int w64) {
    return w64 ? c->r[reg & 15u] : (uint64_t)(uint32_t)c->r[reg & 15u];
}
static JANUS_X64_UNUSED void _fb_r_set(janus_x64_cpu_t *c, unsigned reg, uint64_t v, int w64) {
    c->r[reg & 15u] = w64 ? v : (uint64_t)(uint32_t)v;
}
static JANUS_X64_UNUSED int _fb_cond(const janus_x64_cpu_t *c, uint8_t cc) {
    switch (cc & 0xFu) {
        case 0x0: return x64_cc_o(c);
        case 0x1: return !x64_cc_o(c);
        case 0x2: return x64_cc_b(c);
        case 0x3: return !x64_cc_b(c);
        case 0x4: return x64_cc_e(c);
        case 0x5: return !x64_cc_e(c);
        case 0x6: return x64_cc_be(c);
        case 0x7: return !x64_cc_be(c);
        case 0x8: return x64_cc_s(c);
        case 0x9: return !x64_cc_s(c);
        case 0xA: return x64_cc_p(c);
        case 0xB: return !x64_cc_p(c);
        case 0xC: return x64_cc_l(c);
        case 0xD: return !x64_cc_l(c);
        case 0xE: return x64_cc_le(c);
        case 0xF: return !x64_cc_le(c);
        default: return 0;
    }
}
static JANUS_X64_UNUSED uint64_t _fb_decode_ea(
    janus_x64_cpu_t *c, uint64_t *pc, uint8_t modrm, uint8_t rex
) {
    uint8_t mod = (modrm >> 6) & 3u;
    uint8_t rm = (modrm & 7u) | ((rex & 1u) << 3);
    uint64_t ea = 0ull;
    if ((modrm & 7u) == 4u) {
        uint8_t sib = janus_x64_mem_r8(c->bus, (*pc)++);
        uint8_t scale = (sib >> 6) & 3u;
        uint8_t idx = ((sib >> 3) & 7u) | ((rex & 2u) << 2);
        uint8_t base = (sib & 7u) | ((rex & 1u) << 3);
        if (mod == 0u && (base & 7u) == 5u) {
            int32_t d = (int32_t)janus_x64_mem_r32(c->bus, *pc); *pc += 4ull;
            ea = (uint64_t)(int64_t)d;
        } else {
            ea = c->r[base & 15u];
        }
        if (idx != 4u) ea += c->r[idx & 15u] << scale;
    } else if (mod == 0u && (modrm & 7u) == 5u) {
        int32_t d = (int32_t)janus_x64_mem_r32(c->bus, *pc); *pc += 4ull;
        return *pc + (uint64_t)(int64_t)d;
    } else {
        ea = c->r[rm & 15u];
    }
    if (mod == 1u) {
        int8_t d = (int8_t)janus_x64_mem_r8(c->bus, (*pc)++);
        ea += (uint64_t)(int64_t)d;
    } else if (mod == 2u) {
        int32_t d = (int32_t)janus_x64_mem_r32(c->bus, *pc); *pc += 4ull;
        ea += (uint64_t)(int64_t)d;
    }
    return ea;
}
static JANUS_X64_UNUSED void janus_x64_fallback_interp(janus_x64_cpu_t *c) {
    janus_x64_fallback_hits++;
    janus_x64_last_fallback_va = c->rip;
    uint64_t steps = 0ull;
    while (!c->halted) {
        if (c->rip == JANUS_X64_RET_SENTINEL || ((c->rip & JANUS_X64_IMPORT_MASK) == JANUS_X64_IMPORT_BASE)) {
            return;
        }
        if (++steps > janus_x64_fallback_budget) {
            janus_x64_fallback_budget_exceeded = 1;
            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->rip; }
            c->halted = 1;
            return;
        }
        janus_x64_fallback_insns++;
        uint64_t pc = c->rip;
        uint8_t rex = 0u;
        uint8_t b = janus_x64_mem_r8(c->bus, pc++);
        while (b == 0x66u || b == 0xF2u || b == 0xF3u || (b >= 0x40u && b <= 0x4Fu)) {
            if (b >= 0x40u && b <= 0x4Fu) rex = b;
            b = janus_x64_mem_r8(c->bus, pc++);
        }
        int w64 = (rex & 8u) ? 1 : 0;
        unsigned bits = w64 ? 64u : 32u;
        if (b == 0x90u) { c->rip = pc; continue; }
        if (b == 0xC3u) { c->rip = x64_pop64(c); return; }
        if (b >= 0x50u && b <= 0x57u) {
            unsigned r = (unsigned)(b - 0x50u) | ((rex & 1u) << 3);
            x64_push64(c, c->r[r]); c->rip = pc; continue;
        }
        if (b >= 0x58u && b <= 0x5Fu) {
            unsigned r = (unsigned)(b - 0x58u) | ((rex & 1u) << 3);
            c->r[r] = x64_pop64(c); c->rip = pc; continue;
        }
        if (b >= 0xB8u && b <= 0xBFu) {
            unsigned r = (unsigned)(b - 0xB8u) | ((rex & 1u) << 3);
            if (w64) { uint64_t imm = janus_x64_mem_r64(c->bus, pc); pc += 8ull; c->r[r] = imm; }
            else { uint32_t imm = janus_x64_mem_r32(c->bus, pc); pc += 4ull; c->r[r] = (uint64_t)imm; }
            c->rip = pc; continue;
        }
        if (b == 0xEBu) { int8_t d = (int8_t)janus_x64_mem_r8(c->bus, pc++); c->rip = pc + (uint64_t)(int64_t)d; continue; }
        if (b == 0xE9u) { int32_t d = (int32_t)janus_x64_mem_r32(c->bus, pc); pc += 4ull; c->rip = pc + (uint64_t)(int64_t)d; return; }
        if (b == 0xE8u) { int32_t d = (int32_t)janus_x64_mem_r32(c->bus, pc); pc += 4ull; x64_push64(c, pc); c->rip = pc + (uint64_t)(int64_t)d; return; }
        if (b >= 0x70u && b <= 0x7Fu) {
            int8_t d = (int8_t)janus_x64_mem_r8(c->bus, pc++);
            c->rip = _fb_cond(c, b & 0xFu) ? (pc + (uint64_t)(int64_t)d) : pc;
            continue;
        }
        if (b == 0x0Fu) {
            uint8_t b2 = janus_x64_mem_r8(c->bus, pc++);
            if (b2 == 0x1Eu) { uint8_t m = janus_x64_mem_r8(c->bus, pc++); (void)m; c->rip = pc; continue; }
            if (b2 == 0x1Fu) {
                uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
                if ((modrm >> 6) != 3u) (void)_fb_decode_ea(c, &pc, modrm, rex);
                c->rip = pc; continue;
            }
            if (b2 >= 0x80u && b2 <= 0x8Fu) {
                int32_t d = (int32_t)janus_x64_mem_r32(c->bus, pc); pc += 4ull;
                c->rip = _fb_cond(c, b2 & 0xFu) ? (pc + (uint64_t)(int64_t)d) : pc;
                continue;
            }
            if (b2 == 0xAFu) {
                uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
                unsigned reg = ((modrm >> 3) & 7u) | ((rex & 4u) << 1);
                unsigned rm = (modrm & 7u) | ((rex & 1u) << 3);
                uint64_t rhs = ((modrm >> 6) == 3u) ? _fb_r_get(c, rm, w64)
                    : (w64 ? janus_x64_mem_r64(c->bus, _fb_decode_ea(c, &pc, modrm, rex))
                           : (uint64_t)janus_x64_mem_r32(c->bus, _fb_decode_ea(c, &pc, modrm, rex)));
                uint64_t lhs = _fb_r_get(c, reg, w64);
                _fb_r_set(c, reg, lhs * rhs, w64);
                c->rip = pc; continue;
            }
            if (b2 == 0xB6u || b2 == 0xB7u) {
                uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
                unsigned reg = ((modrm >> 3) & 7u) | ((rex & 4u) << 1);
                unsigned rm = (modrm & 7u) | ((rex & 1u) << 3);
                uint64_t val = 0ull;
                if ((modrm >> 6) == 3u) val = c->r[rm] & ((b2 == 0xB6u) ? 0xFFull : 0xFFFFull);
                else { uint64_t ea = _fb_decode_ea(c, &pc, modrm, rex); val = (b2 == 0xB6u) ? janus_x64_mem_r8(c->bus, ea) : janus_x64_mem_r16(c->bus, ea); }
                _fb_r_set(c, reg, val, w64);
                c->rip = pc; continue;
            }
        }
        if (b == 0x89u || b == 0x8Bu || b == 0x8Du || b == 0x01u || b == 0x03u || b == 0x29u || b == 0x2Bu || b == 0x31u || b == 0x33u || b == 0x39u || b == 0x3Bu || b == 0x21u || b == 0x23u || b == 0x09u || b == 0x0Bu || b == 0x85u) {
            uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
            unsigned reg = ((modrm >> 3) & 7u) | ((rex & 4u) << 1);
            unsigned rm = (modrm & 7u) | ((rex & 1u) << 3);
            int is_reg_rm = ((modrm >> 6) == 3u);
            uint64_t ea = is_reg_rm ? 0ull : _fb_decode_ea(c, &pc, modrm, rex);
            if (b == 0x8Du) { _fb_r_set(c, reg, ea, w64); c->rip = pc; continue; }
            if (b == 0x89u) {
                uint64_t v = _fb_r_get(c, reg, w64);
                if (is_reg_rm) _fb_r_set(c, rm, v, w64);
                else if (w64) janus_x64_mem_w64(c->bus, ea, v);
                else janus_x64_mem_w32(c->bus, ea, (uint32_t)v);
                c->rip = pc; continue;
            }
            if (b == 0x8Bu) {
                uint64_t v = is_reg_rm ? _fb_r_get(c, rm, w64) : (w64 ? janus_x64_mem_r64(c->bus, ea) : (uint64_t)janus_x64_mem_r32(c->bus, ea));
                _fb_r_set(c, reg, v, w64); c->rip = pc; continue;
            }
            int dir_to_reg = (b & 2u) != 0u;
            uint64_t rm_v = is_reg_rm ? _fb_r_get(c, rm, w64) : (w64 ? janus_x64_mem_r64(c->bus, ea) : (uint64_t)janus_x64_mem_r32(c->bus, ea));
            uint64_t rg_v = _fb_r_get(c, reg, w64);
            uint64_t lhs = dir_to_reg ? rg_v : rm_v;
            uint64_t rhs = dir_to_reg ? rm_v : rg_v;
            uint64_t res = lhs;
            uint8_t opk = b & 0xFCu;
            if (b == 0x85u) { (void)x64_logic_flags(c, rm_v & rg_v, bits); c->rip = pc; continue; }
            else if (opk == 0x00u) res = x64_add_flags(c, lhs, rhs, 0ull, bits);
            else if (opk == 0x08u) res = x64_logic_flags(c, lhs | rhs, bits);
            else if (opk == 0x20u) res = x64_logic_flags(c, lhs & rhs, bits);
            else if (opk == 0x28u) res = x64_sub_flags(c, lhs, rhs, 0ull, bits);
            else if (opk == 0x30u) res = x64_logic_flags(c, lhs ^ rhs, bits);
            else if (opk == 0x38u) { (void)x64_sub_flags(c, lhs, rhs, 0ull, bits); c->rip = pc; continue; }
            if (dir_to_reg) _fb_r_set(c, reg, res, w64);
            else if (is_reg_rm) _fb_r_set(c, rm, res, w64);
            else if (w64) janus_x64_mem_w64(c->bus, ea, res);
            else janus_x64_mem_w32(c->bus, ea, (uint32_t)res);
            c->rip = pc; continue;
        }
        if (b == 0x81u || b == 0x83u || b == 0xC1u || b == 0xC7u || b == 0x69u || b == 0x6Bu) {
            uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
            unsigned reg = ((modrm >> 3) & 7u) | ((rex & 4u) << 1);
            unsigned sub = (modrm >> 3) & 7u;
            unsigned rm = (modrm & 7u) | ((rex & 1u) << 3);
            int is_reg_rm = ((modrm >> 6) == 3u);
            uint64_t ea = is_reg_rm ? 0ull : _fb_decode_ea(c, &pc, modrm, rex);
            uint64_t imm = (b == 0x83u || b == 0xC1u || b == 0x6Bu)
                ? (uint64_t)(int64_t)(int8_t)janus_x64_mem_r8(c->bus, pc++)
                : (uint64_t)(int64_t)(int32_t)janus_x64_mem_r32(c->bus, pc);
            if (b == 0x81u || b == 0xC7u || b == 0x69u) pc += 4ull;
            if (b == 0xC7u && sub == 0u) {
                if (is_reg_rm) _fb_r_set(c, rm, imm, w64);
                else if (w64) janus_x64_mem_w64(c->bus, ea, imm);
                else janus_x64_mem_w32(c->bus, ea, (uint32_t)imm);
                c->rip = pc; continue;
            }
            uint64_t lhs = is_reg_rm ? _fb_r_get(c, rm, w64) : (w64 ? janus_x64_mem_r64(c->bus, ea) : (uint64_t)janus_x64_mem_r32(c->bus, ea));
            if (b == 0x69u || b == 0x6Bu) {
                _fb_r_set(c, reg, lhs * imm, w64); c->rip = pc; continue;
            }
            uint64_t res = lhs;
            if (b == 0xC1u) {
                unsigned cnt = (unsigned)(imm & (w64 ? 63u : 31u));
                if (sub == 4u) res = x64_shl_flags(c, lhs, cnt, bits);
                else if (sub == 5u) res = x64_shr_flags(c, lhs, cnt, bits);
                else if (sub == 7u) res = x64_sar_flags(c, lhs, cnt, bits);
            } else {
                if (sub == 0u) res = x64_add_flags(c, lhs, imm, 0ull, bits);
                else if (sub == 1u) res = x64_logic_flags(c, lhs | imm, bits);
                else if (sub == 4u) res = x64_logic_flags(c, lhs & imm, bits);
                else if (sub == 5u) res = x64_sub_flags(c, lhs, imm, 0ull, bits);
                else if (sub == 6u) res = x64_logic_flags(c, lhs ^ imm, bits);
                else if (sub == 7u) { (void)x64_sub_flags(c, lhs, imm, 0ull, bits); c->rip = pc; continue; }
            }
            if (is_reg_rm) _fb_r_set(c, rm, res, w64);
            else if (w64) janus_x64_mem_w64(c->bus, ea, res);
            else janus_x64_mem_w32(c->bus, ea, (uint32_t)res);
            c->rip = pc; continue;
        }
        if (b == 0xFFu) {
            uint8_t modrm = janus_x64_mem_r8(c->bus, pc++);
            unsigned sub = (modrm >> 3) & 7u;
            unsigned rm = (modrm & 7u) | ((rex & 1u) << 3);
            int is_reg_rm = ((modrm >> 6) == 3u);
            uint64_t ea = is_reg_rm ? 0ull : _fb_decode_ea(c, &pc, modrm, rex);
            uint64_t tv = is_reg_rm ? c->r[rm] : janus_x64_mem_r64(c->bus, ea);
            if (sub == 2u) { x64_push64(c, pc); c->rip = tv; return; }
            if (sub == 4u) { c->rip = tv; return; }
        }
        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->rip; }
        c->halted = 1;
        return;
    }
}
#endif /* JANUS_X64_FALLBACK_INTERP_DEFINED */
'''

CC_EXPR = {
    "o":  "x64_cc_o(c)",
    "no": "(!x64_cc_o(c))",
    "b":  "x64_cc_b(c)", "c": "x64_cc_b(c)", "nae": "x64_cc_b(c)",
    "nb": "(!x64_cc_b(c))", "nc": "(!x64_cc_b(c))", "ae": "(!x64_cc_b(c))",
    "e":  "x64_cc_e(c)", "z": "x64_cc_e(c)",
    "ne": "(!x64_cc_e(c))", "nz": "(!x64_cc_e(c))",
    "be": "x64_cc_be(c)", "na": "x64_cc_be(c)",
    "a":  "(!x64_cc_be(c))", "nbe": "(!x64_cc_be(c))",
    "s":  "x64_cc_s(c)",
    "ns": "(!x64_cc_s(c))",
    "p":  "x64_cc_p(c)", "pe": "x64_cc_p(c)",
    "np": "(!x64_cc_p(c))", "po": "(!x64_cc_p(c))",
    "l":  "x64_cc_l(c)", "nge": "x64_cc_l(c)",
    "ge": "(!x64_cc_l(c))", "nl": "(!x64_cc_l(c))",
    "le": "x64_cc_le(c)", "ng": "x64_cc_le(c)",
    "g":  "(!x64_cc_le(c))", "nle": "(!x64_cc_le(c))",
}
JCC_MAP = {f"j{k}": v for k, v in CC_EXPR.items()}
SETCC_MAP = {f"set{k}": v for k, v in CC_EXPR.items()}
CMOVCC_MAP = {f"cmov{k}": v for k, v in CC_EXPR.items()}


@dataclass
class DecodedX64Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs_insn: capstone.CsInsn


def _make_cs64() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def _strip_prefix_mn(mn: str) -> Tuple[str, str]:
    parts = mn.split()
    if len(parts) == 2 and parts[0] in ("rep", "repe", "repz", "repne", "repnz", "lock"):
        return parts[0], parts[1]
    if len(parts) == 2 and parts[0] == "bnd":
        return "", parts[1]
    return "", mn


def _disasm_one64(md: capstone.Cs, driver: LoadedDriver, va: int) -> Optional[DecodedX64Insn]:
    if not driver.is_code_va(va):
        return None
    avail = min(15, driver.image_base + len(driver.image) - va)
    if avail <= 0:
        return None
    chunk = driver.read_bytes(va, avail)
    for ins in md.disasm(chunk, va, count=1):
        return DecodedX64Insn(
            address=ins.address,
            size=ins.size,
            raw=bytes(ins.bytes),
            mnemonic=ins.mnemonic,
            op_str=ins.op_str,
            cs_insn=ins,
        )
    return None


def _discover_switch_targets_in_fn(driver: LoadedDriver, fn_begin: int, fn_end: int,
                                   insns: Dict[int, DecodedX64Insn]) -> List[int]:
    """Recover MSVC x64 image-base-relative 32-bit switch table targets within a .pdata function."""
    targets: List[int] = []
    base = driver.image_base
    # Pattern: `mov reg32, dword ptr [rbase + ridx*4 + disp]` where disp is an RVA table in the image
    # Iterate only VAs inside [fn_begin, fn_end) in O(fn_size) instead of sorting all insns per function!
    for va in range(fn_begin, fn_end):
        ins = insns.get(va)
        if ins is None:
            continue
        cs = ins.cs_insn
        if ins.mnemonic in ("mov", "movsxd") and len(cs.operands) == 2:
            op1 = cs.operands[1]
            if op1.type == X.X86_OP_MEM and op1.mem.scale == 4 and op1.mem.disp > 0:
                tbl_va = base + (op1.mem.disp & 0xFFFFFFFF)
                if not driver.va_in_image(tbl_va):
                    continue
                for i in range(512):
                    ent_va = tbl_va + i * 4
                    if not driver.va_in_image(ent_va + 3):
                        break
                    rva = driver.read_u32(ent_va)
                    tgt = base + rva
                    if not (fn_begin <= tgt < fn_end):
                        break
                    targets.append(tgt)
    return targets


def discover_x64_blocks(
    driver: LoadedDriver,
    extra_seeds: Optional[List[int]] = None,
) -> Tuple[Dict[int, DecodedX64Insn], List[int]]:
    """Fixed-point recursive descent seeded from entry, exports, and PE32+ .pdata functions."""
    md = _make_cs64()
    insns: Dict[int, DecodedX64Insn] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    fn_ranges: List[Tuple[int, int]] = [(pf.begin_va, pf.end_va) for pf in driver.pdata_funcs]

    def add_seed(va: int) -> None:
        if driver.is_code_va(va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    add_seed(driver.entry_va)
    for exp_va in driver.exports.values():
        add_seed(exp_va)
    for pf in driver.pdata_funcs:
        add_seed(pf.begin_va)
    for rva in driver.reloc_targets:
        add_seed(rva)
    if extra_seeds:
        for s in extra_seeds:
            add_seed(s)

    _NORETURN_IMPORTS = frozenset({
        "stack_chk_fail", "exit", "_exit", "abort", "err", "errx", "errc",
        "verr", "verrx", "assert_rtn", "longjmp", "siglongjmp",
    })

    def _is_noreturn_target(tgt_va: int) -> bool:
        ie = driver.iat_by_va.get(tgt_va)
        if ie is not None:
            nm = ie.name.lstrip("_").split("@", 1)[0].split("$", 1)[0]
            if nm in _NORETURN_IMPORTS:
                return True
        if driver.is_code_va(tgt_va):
            si = _disasm_one64(md, driver, tgt_va)
            if si is not None and si.mnemonic == "jmp" and len(si.cs_insn.operands) == 1:
                op = si.cs_insn.operands[0]
                if op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP:
                    slot = (si.address + si.size + op.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    sie = driver.iat_by_va.get(slot)
                    if sie is not None:
                        nm = sie.name.lstrip("_").split("@", 1)[0].split("$", 1)[0]
                        if nm in _NORETURN_IMPORTS:
                            return True
        return False

    def drain_queue() -> None:
        while queue:
            va = queue.pop()
            while va not in insns and driver.is_code_va(va):
                ins = _disasm_one64(md, driver, va)
                if ins is None:
                    break
                insns[va] = ins
                next_va = va + ins.size
                _pfx, base_mn = _strip_prefix_mn(ins.mnemonic)

                if base_mn in ("ret", "retf", "int3", "ud2", "hlt"):
                    break
                if base_mn == "jmp":
                    if ins.cs_insn.operands:
                        op0 = ins.cs_insn.operands[0]
                        if op0.type == X.X86_OP_IMM:
                            add_seed(op0.imm & 0xFFFFFFFFFFFFFFFF)
                    break
                if base_mn in JCC_MAP or base_mn in ("loop", "loope", "loopz", "loopne", "loopnz", "jrcxz", "jecxz"):
                    if ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        add_seed(ins.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF)
                    add_seed(next_va)
                    break
                if base_mn == "call":
                    is_noret = False
                    if ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        c_tgt = ins.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                        add_seed(c_tgt)
                        is_noret = _is_noreturn_target(c_tgt)
                    if not is_noret:
                        add_seed(next_va)
                    break
                va = next_va

    drain_queue()

    # O(1) mid-instruction overlap check (max x86-64 instruction length is 15 bytes)
    def _is_mid_insn(va: int) -> bool:
        for back in range(1, 15):
            prev = insns.get(va - back)
            if prev is not None and prev.size > back:
                return True
        return False

    # PE32+ binaries (especially MinGW-w64 without .pdata) store CRT/TLS/callback function pointers
    # in .data/.rdata/.CRT/.tls; seed valid non-mid-instruction code pointers into the fixed point.
    if driver.fmt.startswith("PE"):
        for sec in driver.sections:
            if sec.name in (".data", ".rdata", ".CRT", ".tls") and sec.vsize >= 8:
                soff = sec.vaddr - driver.image_base
                if 0 <= soff and soff + sec.vsize <= len(driver.image):
                    for o in range(0, sec.vsize - 7, 8):
                        cand_va = int.from_bytes(driver.image[soff + o:soff + o + 8], "little")
                        if (
                            driver.is_code_va(cand_va)
                            and cand_va not in leaders
                            and not _is_mid_insn(cand_va)
                        ):
                            add_seed(cand_va)
        drain_queue()

    # Recover intra-function MSVC x64 switch-table targets AND RIP-relative leaf callbacks (`lea reg, [rip+disp]`)
    def _looks_like_leaf_code(va: int) -> bool:
        if not driver.is_code_va(va):
            return False
        if _is_mid_insn(va):
            return False
        probe = driver.read_bytes(va, min(12, driver.image_base + len(driver.image) - va))
        if len(probe) >= 6:
            if probe[1] == 0 and probe[3] == 0 and probe[5] == 0 and all(0x20 <= probe[i] <= 0x7E for i in (0, 2, 4)):
                return False
            if all(0x20 <= b <= 0x7E for b in probe[:6]):
                return False
        cur = va
        for _ in range(32):
            if cur in insns:
                return True
            ci = _disasm_one64(md, driver, cur)
            if ci is None:
                return False
            _p, bm = _strip_prefix_mn(ci.mnemonic)
            if bm in ("int3", "ud2", "hlt", "cli", "sti", "sldt", "retf") or bm.startswith("f"):
                return False
            if bm == "call" and ci.cs_insn.operands and ci.cs_insn.operands[0].type == X.X86_OP_IMM:
                ctgt = ci.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                if driver.is_code_va(ctgt):
                    return True
            if bm in ("ret", "jmp"):
                return True
            cur += ci.size
        return False

    synth_fn_starts = sorted(
        v for v in (set(driver.exports.values()) | set(driver.reloc_targets))
        if driver.is_code_va(v)
    ) if (not fn_ranges and len(driver.exports) >= 20) else []

    def _enclosing_fn(va: int) -> Optional[Tuple[int, int]]:
        for fb, fe in fn_ranges:
            if fb <= va < fe:
                return (fb, fe)
        if synth_fn_starts:
            import bisect
            idx = bisect.bisect_right(synth_fn_starts, va) - 1
            if idx >= 0:
                fb = synth_fn_starts[idx]
                fe = synth_fn_starts[idx + 1] if (idx + 1) < len(synth_fn_starts) else (fb + 0x100000)
                if fb <= va < fe:
                    return (fb, fe)
        return None

    def _lea_has_nearby_ijmp(lea_ins: DecodedX64Insn, max_steps: int = 24) -> bool:
        scan_va = lea_ins.address + lea_ins.size
        for _ in range(max_steps):
            ni = insns.get(scan_va)
            if ni is None:
                break
            if ni.mnemonic == "jmp" and ni.cs_insn and ni.cs_insn.operands and ni.cs_insn.operands[0].type != X.X86_OP_IMM:
                return True
            if ni.mnemonic in ("ret", "jmp"):
                break
            scan_va += ni.size
        return False

    # Recover GCC/Clang x86-64 PIC 32-bit relative switch jump tables with bound checks:
    #   lea reg_tbl, [rip + disp]  -> best_tbl
    #   ... (cmp/and idx, bound) ...
    #   movsxd reg_off, dword ptr [reg_tbl + idx*4]
    #   add reg_off, reg_tbl
    #   jmp reg_off
    jump_table_ranges: List[Tuple[int, int]] = []

    def _recover_pic_jump_tables() -> int:
        lea_by_reg: Dict[int, List[Tuple[int, int]]] = {}
        for va, ins in sorted(insns.items()):
            cs = ins.cs_insn
            if ins.mnemonic == "lea" and len(cs.operands) == 2:
                op0, op1 = cs.operands
                if op0.type == X.X86_OP_REG and op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP:
                    lea_by_reg.setdefault(op0.reg, []).append((va, (va + ins.size + op1.mem.disp) & 0xFFFFFFFFFFFFFFFF))
        added_jt = 0
        sorted_vas = sorted(insns)
        jt_sites: List[Tuple[int, int, int, bool]] = []
        for idx_i, va in enumerate(sorted_vas):
            ins = insns[va]
            cs = ins.cs_insn
            if ins.mnemonic != "movsxd" or len(cs.operands) != 2:
                continue
            op0, op1 = cs.operands
            if not (op0.type == X.X86_OP_REG and op1.type == X.X86_OP_MEM and op1.mem.scale == 4 and op1.mem.base != 0):
                continue
            add_idx = -1
            jmp_found = False
            for fwd in range(1, 8):
                if idx_i + fwd >= len(sorted_vas):
                    break
                ni = insns[sorted_vas[idx_i + fwd]]
                if ni.address - va > 0x40:
                    break
                if add_idx < 0:
                    if (
                        ni.mnemonic == "add"
                        and len(ni.cs_insn.operands) == 2
                        and ni.cs_insn.operands[0].type == X.X86_OP_REG
                        and ni.cs_insn.operands[0].reg == op0.reg
                    ):
                        add_idx = idx_i + fwd
                    elif ni.mnemonic in ("jmp", "ret", "call") or ni.mnemonic in JCC_MAP:
                        break
                else:
                    if (
                        ni.mnemonic == "jmp"
                        and len(ni.cs_insn.operands) == 1
                        and ni.cs_insn.operands[0].type == X.X86_OP_REG
                        and ni.cs_insn.operands[0].reg == op0.reg
                    ):
                        jmp_found = True
                        break
                    elif ni.mnemonic in ("jmp", "ret", "call") or ni.mnemonic in JCC_MAP:
                        break
            if not jmp_found:
                continue
            cands = lea_by_reg.get(op1.mem.base, [])
            best_tbl = None
            for lva, tva in cands:
                if lva < va and (va - lva) <= 0x2000:
                    best_tbl = tva
            if best_tbl is None or not driver.va_in_image(best_tbl):
                continue
            max_cnt = 128
            has_bound = False
            for back in range(1, 24):
                if idx_i - back >= 0:
                    prev = insns[sorted_vas[idx_i - back]]
                    if prev.address < va - 0x60:
                        break
                    if prev.mnemonic in ("cmp", "and") and len(prev.cs_insn.operands) == 2 and prev.cs_insn.operands[1].type == X.X86_OP_IMM:
                        bnd = prev.cs_insn.operands[1].imm
                        if 0 < bnd <= 512:
                            max_cnt = bnd + 1
                            has_bound = True
                            break
            jt_sites.append((va, best_tbl, max_cnt, has_bound))

        all_tbl_starts = {t for _, t, _, _ in jt_sites}
        for va, best_tbl, max_cnt, has_bound in jt_sites:
            max_dist = 0x40000 if has_bound else 0x4000
            valid_n = 0
            for ti in range(max_cnt):
                ent_va = best_tbl + ti * 4
                if ti > 0 and ent_va in all_tbl_starts:
                    break
                if not driver.va_in_image(ent_va + 3):
                    break
                raw_u32 = driver.read_u32(ent_va)
                s_off = raw_u32 - 0x100000000 if (raw_u32 & 0x80000000) else raw_u32
                tgt = (best_tbl + s_off) & 0xFFFFFFFFFFFFFFFF
                if not driver.is_code_va(tgt) or abs(tgt - va) > max_dist or _is_mid_insn(tgt):
                    break
                valid_n += 1
                if tgt not in leaders:
                    add_seed(tgt)
                    added_jt += 1
            if valid_n >= 2 and driver.is_code_va(best_tbl):
                jump_table_ranges.append((best_tbl, best_tbl + valid_n * 4))
        return added_jt

    for _jt_pass in range(4):
        if not _recover_pic_jump_tables():
            break
        drain_queue()

    changed = True
    while changed:
        changed = False
        for fn_begin, fn_end in fn_ranges:
            for tgt in _discover_switch_targets_in_fn(driver, fn_begin, fn_end, insns):
                if tgt not in leaders and not _is_mid_insn(tgt):
                    add_seed(tgt)
                    changed = True

        for va, ins in list(insns.items()):
            # Recover PE32+ (MinGW/GCC) RIP-relative 32-bit signed jump tables (`lea reg, [rip + tbl]`)
            if driver.fmt.startswith("PE") and ins.mnemonic == "lea" and len(ins.cs_insn.operands) == 2:
                op1 = ins.cs_insn.operands[1]
                if op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP and op1.mem.index == 0:
                    tbl_va = (ins.address + ins.size + op1.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    if driver.va_in_image(tbl_va) and not driver.is_code_va(tbl_va):
                        cand: List[int] = []
                        for i in range(256):
                            ent_va = tbl_va + i * 4
                            if not driver.va_in_image(ent_va + 3):
                                break
                            raw_d = driver.read_u32(ent_va)
                            s_d = raw_d - 0x100000000 if raw_d >= 0x80000000 else raw_d
                            if s_d == 0:
                                break
                            tgt_rel = (tbl_va + s_d) & 0xFFFFFFFFFFFFFFFF
                            if driver.is_code_va(tgt_rel) and abs(tgt_rel - ins.address) < 0x10000 and not _is_mid_insn(tgt_rel):
                                ci = _disasm_one64(md, driver, tgt_rel)
                                if ci is None or ci.mnemonic in ("int1", "int3", "ud2", "hlt", "cli", "sti", "sldt", "retf"):
                                    break
                                cand.append(tgt_rel)
                            else:
                                break
                        if len(cand) >= 3:
                            for ct in cand:
                                if ct not in leaders and not _is_mid_insn(ct):
                                    add_seed(ct)
                                    changed = True
            # Recover absolute 64-bit jump tables (`jmp qword ptr [idx*8 + disp]`)
            if ins.mnemonic == "jmp" and len(ins.cs_insn.operands) == 1:
                op0 = ins.cs_insn.operands[0]
                if op0.type == X.X86_OP_MEM and op0.mem.scale == 8 and op0.mem.disp > 0 and op0.mem.base == 0:
                    tbl_va = op0.mem.disp & 0xFFFFFFFFFFFFFFFF
                    if driver.va_in_image(tbl_va):
                        for i in range(512):
                            ent_va = tbl_va + i * 8
                            if not driver.va_in_image(ent_va + 7):
                                break
                            tgt_abs = int.from_bytes(driver.read_bytes(ent_va, 8), "little")
                            if driver.is_code_va(tgt_abs) and abs(tgt_abs - ins.address) < 0x100000:
                                if tgt_abs not in leaders and not _is_mid_insn(tgt_abs):
                                    add_seed(tgt_abs)
                                    changed = True
                            else:
                                break
            if ins.mnemonic == "lea" and len(ins.cs_insn.operands) == 2:
                op1 = ins.cs_insn.operands[1]
                if op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP and op1.mem.index == 0:
                    tgt = (ins.address + ins.size + op1.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    if tgt not in insns and tgt not in leaders and _looks_like_leaf_code(tgt):
                        add_seed(tgt)
                        changed = True
        if _recover_pic_jump_tables():
            changed = True
        if changed:
            drain_queue()

    # Prune any bytes accidentally disassembled inside inline .text jump tables
    if jump_table_ranges:
        for va in list(insns.keys()):
            if any(tb <= va < te for tb, te in jump_table_ranges):
                del insns[va]
                leaders.discard(va)

    # Sorted instruction-boundary block leaders across .pdata, switch tables, and RIP-relative leaf callbacks
    valid_leaders = sorted(v for v in leaders if v in insns)
    return insns, valid_leaders


# ============================================================================
# Operand & Expression Emission Helpers
# ============================================================================

def _reg_read64(reg: int) -> Tuple[str, int]:
    if reg in REG64_MAP:
        return f"x64_r64(c, {REG64_MAP[reg]})", 64
    if reg in REG32_MAP:
        return f"(uint64_t)x64_r32(c, {REG32_MAP[reg]})", 32
    if reg in REG16_MAP:
        return f"(uint64_t)x64_r16(c, {REG16_MAP[reg]})", 16
    if reg in REG8L_MAP:
        return f"(uint64_t)x64_r8l(c, {REG8L_MAP[reg]})", 8
    if reg in REG8H_MAP:
        return f"(uint64_t)x64_r8h(c, {REG8H_MAP[reg]})", 8
    if reg in SEG_REGS:
        return "0ull", 16
    raise UnsupportedInstructionError(f"Unsupported x86-64 register id {reg}")


def _reg_write64(reg: int, val_expr: str) -> str:
    if reg in REG64_MAP:
        return f"x64_w64(c, {REG64_MAP[reg]}, (uint64_t)({val_expr}));"
    if reg in REG32_MAP:
        return f"x64_w32(c, {REG32_MAP[reg]}, (uint32_t)({val_expr}));"
    if reg in REG16_MAP:
        return f"x64_w16(c, {REG16_MAP[reg]}, (uint16_t)({val_expr}));"
    if reg in REG8L_MAP:
        return f"x64_w8l(c, {REG8L_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in REG8H_MAP:
        return f"x64_w8h(c, {REG8H_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in SEG_REGS:
        return f"(void)({val_expr});"
    raise UnsupportedInstructionError(f"Unsupported x86-64 register id {reg}")


def _ea_expr64(ins: DecodedX64Insn, op) -> str:
    m = op.mem
    parts: List[str] = []
    if m.segment == X.X86_REG_FS:
        parts.append("(c->fs_base ? c->fs_base : janus_x64_fs_base)")
    elif m.segment == X.X86_REG_GS:
        parts.append("(c->gs_base ? c->gs_base : janus_x64_gs_base)")
    if m.base == X.X86_REG_RIP:
        rip_next = (ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF
        parts.append(f"0x{rip_next:x}ull")
        if m.index != 0 and m.index not in (getattr(X, "X86_REG_RIZ", -1), getattr(X, "X86_REG_EIZ", -1)):
            ire, _ = _reg_read64(m.index)
            parts.append(f"((uint64_t)({ire}) * {m.scale}ull)" if m.scale != 1 else f"(uint64_t)({ire})")
        return "(uint64_t)(" + " + ".join(parts) + ")"
    if m.base != 0:
        be, _ = _reg_read64(m.base)
        parts.append(f"(uint64_t)({be})")
    if m.index != 0 and m.index not in (getattr(X, "X86_REG_RIZ", -1), getattr(X, "X86_REG_EIZ", -1)):
        ire, _ = _reg_read64(m.index)
        parts.append(f"((uint64_t)({ire}) * {m.scale}ull)" if m.scale != 1 else f"(uint64_t)({ire})")
    if m.disp != 0 or not parts:
        d64 = m.disp & 0xFFFFFFFFFFFFFFFF
        parts.append(f"0x{d64:x}ull")
    return "(uint64_t)(" + " + ".join(parts) + ")"


def _mem_r64(ea_expr: str, bits: int) -> str:
    if bits == 8:
        return f"(uint64_t)janus_x64_mem_r8(c->bus, {ea_expr})"
    if bits == 16:
        return f"(uint64_t)janus_x64_mem_r16(c->bus, {ea_expr})"
    if bits == 32:
        return f"(uint64_t)janus_x64_mem_r32(c->bus, {ea_expr})"
    if bits == 64:
        return f"janus_x64_mem_r64(c->bus, {ea_expr})"
    raise UnsupportedInstructionError(f"Unsupported memory read width {bits}")


def _mem_w64(ea_expr: str, val_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_x64_mem_w8(c->bus, {ea_expr}, (uint8_t)({val_expr}));"
    if bits == 16:
        return f"janus_x64_mem_w16(c->bus, {ea_expr}, (uint16_t)({val_expr}));"
    if bits == 32:
        return f"janus_x64_mem_w32(c->bus, {ea_expr}, (uint32_t)({val_expr}));"
    if bits == 64:
        return f"janus_x64_mem_w64(c->bus, {ea_expr}, (uint64_t)({val_expr}));"
    raise UnsupportedInstructionError(f"Unsupported memory write width {bits}")


def _op_bits64(op) -> int:
    if op.type == X.X86_OP_REG:
        if op.reg in REG64_MAP:
            return 64
        if op.reg in REG32_MAP:
            return 32
        if op.reg in REG16_MAP:
            return 16
        if op.reg in REG8L_MAP or op.reg in REG8H_MAP:
            return 8
        if op.reg in SEG_REGS:
            return 16
    if op.size in (1, 2, 4, 8):
        return op.size * 8
    return 64


def _op_read64(ins: DecodedX64Insn, op, force_bits: Optional[int] = None) -> Tuple[str, int]:
    if op.type == X.X86_OP_REG:
        return _reg_read64(op.reg)
    if op.type == X.X86_OP_IMM:
        bits = force_bits or _op_bits64(op)
        mask = (1 << bits) - 1
        return f"0x{op.imm & mask:x}ull", bits
    if op.type == X.X86_OP_MEM:
        bits = force_bits or _op_bits64(op)
        return _mem_r64(_ea_expr64(ins, op), bits), bits
    raise UnsupportedInstructionError(f"Unsupported x86-64 operand type {op.type}")


def _op_write64(ins: DecodedX64Insn, op, val_expr: str, ea_var: Optional[str] = None,
                force_bits: Optional[int] = None) -> str:
    if op.type == X.X86_OP_REG:
        return _reg_write64(op.reg, val_expr)
    if op.type == X.X86_OP_MEM:
        bits = force_bits or _op_bits64(op)
        ea = ea_var if ea_var is not None else _ea_expr64(ins, op)
        return _mem_w64(ea, val_expr, bits)
    raise UnsupportedInstructionError(f"Unsupported x86-64 destination operand type {op.type}")


def _sext_expr64(expr: str, src_bits: int) -> str:
    if src_bits == 8:
        return f"(uint64_t)(int64_t)(int8_t)({expr})"
    if src_bits == 16:
        return f"(uint64_t)(int64_t)(int16_t)({expr})"
    if src_bits == 32:
        return f"(uint64_t)(int64_t)(int32_t)({expr})"
    return f"(uint64_t)({expr})"


def _zext_expr64(expr: str, src_bits: int) -> str:
    if src_bits == 8:
        return f"((uint64_t)({expr}) & 0xffull)"
    if src_bits == 16:
        return f"((uint64_t)({expr}) & 0xffffull)"
    if src_bits == 32:
        return f"((uint64_t)({expr}) & 0xffffffffull)"
    return f"(uint64_t)({expr})"


def _bname64(va: int) -> str:
    return f"B64_{va:016x}"


def _jump_to64(tgt: int, leaders: Set[int], dispatch_fn: str) -> str:
    if tgt in leaders:
        return f"JANUS_MUSTTAIL return {_bname64(tgt)}(c);"
    return f"c->rip = 0x{tgt:x}ull; JANUS_MUSTTAIL return {dispatch_fn}(c);"


def _emit_string_op64(pfx: str, mn: str) -> List[str]:
    width_map = {"b": 1, "w": 2, "d": 4, "q": 8}
    step = width_map[mn[-1]]
    bits = step * 8
    op = mn[:-1]
    rd = {1: "janus_x64_mem_r8", 2: "janus_x64_mem_r16", 4: "janus_x64_mem_r32", 8: "janus_x64_mem_r64"}[step]
    wr = {1: "janus_x64_mem_w8", 2: "janus_x64_mem_w16", 4: "janus_x64_mem_w32", 8: "janus_x64_mem_w64"}[step]
    ct = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[step]
    delta = f"((c->rflags & X86_DF) ? (uint64_t)(-{step}ll) : (uint64_t){step}ull)"

    if op == "movs":
        body = f"{wr}(c->bus, c->r[X64_RDI], {rd}(c->bus, c->r[X64_RSI])); c->r[X64_RSI] += _d; c->r[X64_RDI] += _d;"
    elif op == "stos":
        body = f"{wr}(c->bus, c->r[X64_RDI], ({ct})c->r[X64_RAX]); c->r[X64_RDI] += _d;"
    elif op == "lods":
        w = {1: "x64_w8l(c, X64_RAX, _v);", 2: "x64_w16(c, X64_RAX, _v);",
             4: "x64_w32(c, X64_RAX, _v);", 8: "x64_w64(c, X64_RAX, _v);"}[step]
        body = f"{ct} _v = {rd}(c->bus, c->r[X64_RSI]); {w} c->r[X64_RSI] += _d;"
    elif op == "cmps":
        body = (f"uint64_t _a = {rd}(c->bus, c->r[X64_RSI]); uint64_t _b = {rd}(c->bus, c->r[X64_RDI]); "
                f"(void)x64_sub_flags(c, _a, _b, 0ull, {bits}); c->r[X64_RSI] += _d; c->r[X64_RDI] += _d;")
    elif op == "scas":
        body = (f"uint64_t _a = (uint64_t)({ct})c->r[X64_RAX]; uint64_t _b = {rd}(c->bus, c->r[X64_RDI]); "
                f"(void)x64_sub_flags(c, _a, _b, 0ull, {bits}); c->r[X64_RDI] += _d;")
    elif op == "ins":
        body = f"uint32_t _v = x64_port_in(c, (uint16_t)c->r[X64_RDX], {step}); {wr}(c->bus, c->r[X64_RDI], ({ct})_v); c->r[X64_RDI] += _d;"
    elif op == "outs":
        body = f"uint32_t _v = (uint32_t){rd}(c->bus, c->r[X64_RSI]); x64_port_out(c, (uint16_t)c->r[X64_RDX], _v, {step}); c->r[X64_RSI] += _d;"
    else:
        raise UnsupportedInstructionError(f"Unsupported string op {pfx} {mn}")

    if pfx == "":
        return [f"    {{ uint64_t _d = {delta}; {body} }}"]
    if pfx == "rep" and op not in ("cmps", "scas"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; }} }}"]
    if pfx in ("repe", "repz", "rep"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; if (!x64_cc_e(c)) break; }} }}"]
    if pfx in ("repne", "repnz"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; if (x64_cc_e(c)) break; }} }}"]
    raise UnsupportedInstructionError(f"Unsupported string prefix {pfx} {mn}")


def _emit_insn_x64(
    ins: DecodedX64Insn,
    driver: LoadedDriver,
    leaders: Set[int],
    dispatch_fn: str,
) -> Tuple[List[str], bool]:
    lines: List[str] = []
    hex_bytes = " ".join(f"{b:02x}" for b in ins.raw)
    lines.append(f"    /* {ins.address:016x}: {hex_bytes:<24s} | {ins.mnemonic} {ins.op_str} */")

    pfx, mn = _strip_prefix_mn(ins.mnemonic)
    cs = ins.cs_insn
    ops = list(cs.operands)
    next_va = ins.address + ins.size

    if mn in ("mfence", "lfence", "sfence"):
        lines.append("    JANUS_X64_FENCE();")
        return lines, False
    if mn in ("nop", "fnop", "pause", "endbr64", "endbr32", "fwait", "wait",
              "prefetch", "prefetchw", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "clflush"):
        return lines, False
    if mn == "vzeroupper":
        lines.append("    for (unsigned _i = 0u; _i < 16u; ++_i) { janus_x64_ymm_hi_lo[_i] = 0ull; janus_x64_ymm_hi_hi[_i] = 0ull; }")
        return lines, False
    if mn in ("fninit", "finit"):
        lines.append("    janus_x64_st_top = 0u; janus_x64_fsw = 0u; c->fp_cw_set = 1u; janus_x64_fcw = 0x037Fu; for (unsigned _i = 0u; _i < 8u; ++_i) janus_x64_st[_i] = 0.0;")
        return lines, False
    if mn in ("int3", "int", "ud2", "hlt"):
        lines.append(f"    c->rip = 0x{ins.address:x}ull; c->halted = 1; return;")
        return lines, True
    if mn == "syscall":
        next_va = ins.address + ins.size
        lines.append(
            f"    c->r[X64_RCX] = 0x{next_va:x}ull; c->r[X64_R11] = c->rflags; "
            f"c->rip = 0x{next_va:x}ull; "
            f"if (c->on_import) {{ c->on_import(c, 0xFFFF0000u); if (c->halted) return; }} "
            f"else {{ c->halted = 1; return; }}"
        )
        return lines, False
    if mn == "cld":
        lines.append("    c->rflags &= ~(uint64_t)X86_DF;")
        return lines, False
    if mn == "std":
        lines.append("    c->rflags |= (uint64_t)X86_DF;")
        return lines, False
    if mn == "clc":
        lines.append("    c->rflags &= ~(uint64_t)X86_CF;")
        return lines, False
    if mn == "stc":
        lines.append("    c->rflags |= (uint64_t)X86_CF;")
        return lines, False
    if mn == "cmc":
        lines.append("    c->rflags ^= (uint64_t)X86_CF;")
        return lines, False
    if mn == "lahf":
        lines.append("    x64_w8h(c, X64_RAX, (uint8_t)((c->rflags & 0xD5u) | 0x02u));")
        return lines, False
    if mn == "sahf":
        lines.append("    c->rflags = (c->rflags & ~0xD5ull) | (x64_r8h(c, X64_RAX) & 0xD5u);")
        return lines, False
    if mn == "pushfq":
        lines.append("    x64_push64(c, c->rflags);")
        return lines, False
    if mn == "popfq":
        lines.append("    c->rflags = x64_pop64(c);")
        return lines, False

    if (mn in ("movsb", "movsw", "movsq", "stosb", "stosw", "stosd", "stosq",
               "lodsb", "lodsw", "lodsd", "lodsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
               "scasb", "scasw", "scasd", "scasq", "insb", "insw", "insd", "outsb", "outsw", "outsd")
            or (mn == "movsd" and not any(op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP for op in ops))):
        lines.extend(_emit_string_op64(pfx, mn))
        return lines, False

    if mn in ("mov", "movabs", "movnti"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        lines.append("    " + _op_write64(ins, ops[0], src_e, force_bits=bits))
        return lines, False

    if mn == "movzx":
        dst_bits = _op_bits64(ops[0])
        src_bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=src_bits)
        lines.append("    " + _op_write64(ins, ops[0], _zext_expr64(src_e, src_bits), force_bits=dst_bits))
        return lines, False

    if mn in ("movsx", "movsxd"):
        dst_bits = _op_bits64(ops[0])
        src_bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=src_bits)
        lines.append("    " + _op_write64(ins, ops[0], _sext_expr64(src_e, src_bits), force_bits=dst_bits))
        return lines, False

    if mn == "lea":
        bits = _op_bits64(ops[0])
        lines.append("    " + _op_write64(ins, ops[0], _ea_expr64(ins, ops[1]), force_bits=bits))
        return lines, False

    if mn == "xchg":
        bits = _op_bits64(ops[0])
        if ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[0])
            b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {_mem_r64('_ea', bits)}; uint64_t _b = {b_e}; {_mem_w64('_ea', '_b', bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        elif ops[1].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[1])
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {a_e}; uint64_t _b = {_mem_r64('_ea', bits)}; {_op_write64(ins, ops[0], '_b', force_bits=bits)} {_mem_w64('_ea', '_a', bits)} }}")
        else:
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            lines.append(f"    {{ uint64_t _a = {a_e}; uint64_t _b = {b_e}; {_op_write64(ins, ops[0], '_b', force_bits=bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        return lines, False

    if mn == "xadd":
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        if is_mem:
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {_mem_r64('_ea', bits)}; uint64_t _b = {src_e}; uint64_t _r = x64_add_flags(c, _a, _b, 0ull, {bits}); {_mem_w64('_ea', '_r', bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        else:
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            lines.append(f"    {{ uint64_t _a = {a_e}; uint64_t _b = {src_e}; uint64_t _r = x64_add_flags(c, _a, _b, 0ull, {bits}); {_op_write64(ins, ops[0], '_r', force_bits=bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        return lines, False

    if mn == "cmpxchg":
        bits = _op_bits64(ops[0])
        acc = {8: "x64_r8l(c, X64_RAX)", 16: "x64_r16(c, X64_RAX)",
               32: "x64_r32(c, X64_RAX)", 64: "x64_r64(c, X64_RAX)"}[bits]
        acc_w = {8: "x64_w8l(c, X64_RAX, (uint8_t)_d);", 16: "x64_w16(c, X64_RAX, (uint16_t)_d);",
                 32: "x64_w32(c, X64_RAX, (uint32_t)_d);", 64: "x64_w64(c, X64_RAX, _d);"}[bits]
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        if ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _d = {_mem_r64('_ea', bits)}; uint64_t _a = {acc}; (void)x64_sub_flags(c, _a, _d, 0ull, {bits}); if (x64_cc_e(c)) {{ {_mem_w64('_ea', src_e, bits)} }} else {{ {acc_w} }} }}")
        else:
            d_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            # In 64-bit mode, 32-bit CMPXCHG writes DEST <- DEST on mismatch, zero-extending upper 32 bits!
            zext_else = f" {_op_write64(ins, ops[0], '_d', force_bits=32)}" if bits == 32 else ""
            lines.append(f"    {{ uint64_t _d = {d_e}; uint64_t _a = {acc}; (void)x64_sub_flags(c, _a, _d, 0ull, {bits}); if (x64_cc_e(c)) {{ {_op_write64(ins, ops[0], src_e, force_bits=bits)} }} else {{ {acc_w}{zext_else} }} }}")
        return lines, False

    if mn == "push":
        src_e, _ = _op_read64(ins, ops[0], force_bits=64)
        if ops[0].type == X.X86_OP_IMM:
            src_e = f"0x{ops[0].imm & 0xFFFFFFFFFFFFFFFF:x}ull"
        lines.append(f"    x64_push64(c, {src_e});")
        return lines, False

    if mn == "pop":
        if ops[0].type == X.X86_OP_MEM:
            lines.append(f"    {{ uint64_t _v = x64_pop64(c); {_op_write64(ins, ops[0], '_v', force_bits=64)} }}")
        else:
            lines.append("    " + _op_write64(ins, ops[0], "x64_pop64(c)", force_bits=64))
        return lines, False

    if mn in CMOVCC_MAP:
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        # Note: on x86-64, 32-bit CMOVcc zeros upper 32 bits even if condition is false!
        if bits == 32 and ops[0].type == X.X86_OP_REG:
            lines.append(f"    if ({CMOVCC_MAP[mn]}) {{ {_op_write64(ins, ops[0], src_e, force_bits=32)} }} else {{ x64_w32(c, {REG32_MAP[ops[0].reg]}, x64_r32(c, {REG32_MAP[ops[0].reg]})); }}")
        else:
            lines.append(f"    if ({CMOVCC_MAP[mn]}) {{ {_op_write64(ins, ops[0], src_e, force_bits=bits)} }}")
        return lines, False

    if mn in SETCC_MAP:
        lines.append("    " + _op_write64(ins, ops[0], f"({SETCC_MAP[mn]} ? 1ull : 0ull)", force_bits=8))
        return lines, False

    if mn in ("add", "adc", "sub", "sbb", "cmp", "and", "or", "xor", "test"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        src_r, _ = _op_read64(ins, ops[1], force_bits=bits)
        if mn == "add":
            expr = f"x64_add_flags(c, _a, _b, 0ull, {bits})"
        elif mn == "adc":
            expr = f"x64_add_flags(c, _a, _b, (c->rflags & X86_CF) ? 1ull : 0ull, {bits})"
        elif mn in ("sub", "cmp"):
            expr = f"x64_sub_flags(c, _a, _b, 0ull, {bits})"
        elif mn == "sbb":
            expr = f"x64_sub_flags(c, _a, _b, (c->rflags & X86_CF) ? 1ull : 0ull, {bits})"
        elif mn in ("and", "test"):
            expr = f"x64_logic_flags(c, _a & _b, {bits})"
        elif mn == "or":
            expr = f"x64_logic_flags(c, _a | _b, {bits})"
        else:
            expr = f"x64_logic_flags(c, _a ^ _b, {bits})"
        wb = "" if mn in ("cmp", "test") else _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _b = {src_r}; uint64_t _r = {expr}; (void)_r; {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _b = {src_r}; uint64_t _r = {expr}; (void)_r; {wb} }}")
        return lines, False

    if mn in ("inc", "dec", "neg", "not"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        if mn == "inc":
            expr = f"x64_inc_flags(c, _a, {bits})"
        elif mn == "dec":
            expr = f"x64_dec_flags(c, _a, {bits})"
        elif mn == "neg":
            expr = f"x64_sub_flags(c, 0ull, _a, 0ull, {bits})"
        else:
            expr = f"(~_a & x64_mask({bits}))"
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _r = {expr}; {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _r = {expr}; {wb} }}")
        return lines, False

    if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        cnt_e = _op_read64(ins, ops[1])[0] if len(ops) == 2 else "1u"
        fn = {"shl": "x64_shl_flags", "sal": "x64_shl_flags", "shr": "x64_shr_flags",
              "sar": "x64_sar_flags", "rol": "x64_rol_flags", "ror": "x64_ror_flags"}[mn]
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        return lines, False

    if mn in ("rcl", "rcr"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        cnt_e = _op_read64(ins, ops[1])[0] if len(ops) == 2 else "1u"
        wb = _op_write64(ins, ops[0], "_v", ea_var="_ea" if is_mem else None, force_bits=bits)
        cmask = 63 if bits == 64 else 31
        ea_decl = f"uint64_t _ea = {ea}; " if is_mem else ""
        if mn == "rcl":
            step = f"uint64_t _msb = (_v >> {bits - 1}) & 1ull; _v = ((_v << 1) | _cf) & x64_mask({bits}); _cf = _msb;"
        else:
            step = f"uint64_t _lsb = _v & 1ull; _v = ((_v >> 1) | (_cf << {bits - 1})) & x64_mask({bits}); _cf = _lsb;"
        lines.append(
            f"    {{ {ea_decl}uint64_t _v = ({dst_r}) & x64_mask({bits}); uint32_t _cnt = ((uint32_t)({cnt_e}) & {cmask}u) % {bits + 1}u; "
            f"uint64_t _cf = (c->rflags & X86_CF) ? 1ull : 0ull; "
            f"for (uint32_t _i = 0u; _i < _cnt; ++_i) {{ {step} }} "
            f"if (_cnt) {{ if (_cf) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; }} {wb} }}"
        )
        return lines, False

    if mn in ("shld", "shrd"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        cnt_e = _op_read64(ins, ops[2])[0]
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        cmask = 63 if bits == 64 else 31
        ea_decl = f"uint64_t _ea = {ea}; " if is_mem else ""
        if mn == "shld":
            body = (
                f"uint64_t _cf = (_a >> ({bits}u - _cnt)) & 1ull; "
                f"_r = ((_a << _cnt) | (_b >> ({bits}u - _cnt))) & x64_mask({bits});"
            )
        else:
            body = (
                f"uint64_t _cf = (_a >> (_cnt - 1u)) & 1ull; "
                f"_r = ((_a >> _cnt) | (_b << ({bits}u - _cnt))) & x64_mask({bits});"
            )
        lines.append(
            f"    {{ {ea_decl}uint64_t _a = ({dst_r}) & x64_mask({bits}); uint64_t _b = ({src_e}) & x64_mask({bits}); "
            f"uint32_t _cnt = (uint32_t)({cnt_e}) & {cmask}u; uint64_t _r = _a; "
            f"if (_cnt > 0u && _cnt < {bits}u) {{ {body} "
            f"(void)x64_logic_flags(c, _r, {bits}); "
            f"if (_cf) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; }} {wb} }}"
        )
        return lines, False

    if mn in ("bt", "bts", "btr", "btc"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        bit_e, _ = _op_read64(ins, ops[1])
        if is_mem and ops[1].type == X.X86_OP_REG:
            # Memory BT/BTS/BTR/BTC with register bit index adds signed bit offset / 8 to EA
            ea = _ea_expr64(ins, ops[0])
            sb = _sext_expr64(bit_e, bits)
            mut = ""
            if mn == "bts":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv | (1u << _bi)));"
            elif mn == "btr":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv & ~(1u << _bi)));"
            elif mn == "btc":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv ^ (1u << _bi)));"
            lines.append(f"    {{ int64_t _bo = (int64_t)({sb}); uint64_t _bea = {ea} + (uint64_t)(_bo >> 3); uint32_t _bi = (uint32_t)(_bo & 7); uint8_t _bv = janus_x64_mem_r8(c->bus, _bea); if ((_bv >> _bi) & 1u) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {mut} }}")
        else:
            ea = _ea_expr64(ins, ops[0]) if is_mem else None
            dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
            mut_expr = {"bt": "_a", "bts": "(_a | (1ull << _bi))", "btr": "(_a & ~(1ull << _bi))", "btc": "(_a ^ (1ull << _bi))"}[mn]
            wb = "" if mn == "bt" else _op_write64(ins, ops[0], mut_expr, ea_var="_ea" if is_mem else None, force_bits=bits)
            if is_mem:
                lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint32_t _bi = (uint32_t)({bit_e}) & {bits - 1}u; if ((_a >> _bi) & 1ull) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {wb} }}")
            else:
                lines.append(f"    {{ uint64_t _a = {dst_r}; uint32_t _bi = (uint32_t)({bit_e}) & {bits - 1}u; if ((_a >> _bi) & 1ull) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {wb} }}")
        return lines, False

    if mn in ("bsf", "bsr"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        wb = _op_write64(ins, ops[0], "(uint64_t)_i", force_bits=bits)
        loop = f"for (int _i = 0; _i < {bits}; ++_i) if ((_v >> _i) & 1ull) {{ {wb} break; }}" if mn == "bsf" else f"for (int _i = {bits - 1}; _i >= 0; --_i) if ((_v >> _i) & 1ull) {{ {wb} break; }}"
        lines.append(f"    {{ uint64_t _v = ({src_e}) & x64_mask({bits}); if (_v == 0ull) {{ c->rflags |= X86_ZF; }} else {{ c->rflags &= ~(uint64_t)X86_ZF; {loop} }} }}")
        return lines, False

    if mn == "bswap":
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        if bits == 64:
            lines.append(f"    {{ uint64_t _v = {src_e}; uint64_t _r = ((_v & 0xFFull) << 56) | ((_v & 0xFF00ull) << 40) | ((_v & 0xFF0000ull) << 24) | ((_v & 0xFF000000ull) << 8) | ((_v >> 8) & 0xFF000000ull) | ((_v >> 24) & 0xFF0000ull) | ((_v >> 40) & 0xFF00ull) | ((_v >> 56) & 0xFFull); {_op_write64(ins, ops[0], '_r', force_bits=64)} }}")
        else:
            lines.append(f"    {{ uint32_t _v = (uint32_t)({src_e}); uint32_t _r = ((_v & 0xFFu) << 24) | ((_v & 0xFF00u) << 8) | ((_v >> 8) & 0xFF00u) | ((_v >> 24) & 0xFFu); {_op_write64(ins, ops[0], '_r', force_bits=32)} }}")
        return lines, False

    if mn == "cbw":
        lines.append("    x64_w16(c, X64_RAX, (uint16_t)(int16_t)(int8_t)x64_r8l(c, X64_RAX));")
        return lines, False
    if mn == "cwde":
        lines.append("    x64_w32(c, X64_RAX, (uint32_t)(int32_t)(int16_t)x64_r16(c, X64_RAX));")
        return lines, False
    if mn == "cdqe":
        lines.append("    x64_w64(c, X64_RAX, (uint64_t)(int64_t)(int32_t)x64_r32(c, X64_RAX));")
        return lines, False
    if mn == "cwd":
        lines.append("    x64_w16(c, X64_RDX, ((int16_t)x64_r16(c, X64_RAX) < 0) ? 0xFFFFu : 0u);")
        return lines, False
    if mn == "cdq":
        lines.append("    x64_w32(c, X64_RDX, ((int32_t)x64_r32(c, X64_RAX) < 0) ? 0xFFFFFFFFu : 0u);")
        return lines, False
    if mn == "cqo":
        lines.append("    x64_w64(c, X64_RDX, ((int64_t)x64_r64(c, X64_RAX) < 0) ? ~0ull : 0ull);")
        return lines, False

    if mn == "mul":
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        if bits == 8:
            lines.append(f"    {{ uint16_t _p = (uint16_t)x64_r8l(c, X64_RAX) * (uint16_t)(uint8_t)({src_e}); x64_w16(c, X64_RAX, _p); if (_p >> 8) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        elif bits == 16:
            lines.append(f"    {{ uint32_t _p = (uint32_t)x64_r16(c, X64_RAX) * (uint32_t)(uint16_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); x64_w16(c, X64_RDX, (uint16_t)(_p >> 16)); if (_p >> 16) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        elif bits == 32:
            lines.append(f"    {{ uint64_t _p = (uint64_t)x64_r32(c, X64_RAX) * (uint64_t)(uint32_t)({src_e}); x64_w32(c, X64_RAX, (uint32_t)_p); x64_w32(c, X64_RDX, (uint32_t)(_p >> 32)); if (_p >> 32) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        else:
            lines.append(f"    {{ unsigned __int128 _p = (unsigned __int128)x64_r64(c, X64_RAX) * (unsigned __int128)({src_e}); x64_w64(c, X64_RAX, (uint64_t)_p); x64_w64(c, X64_RDX, (uint64_t)(_p >> 64)); if (_p >> 64) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        return lines, False

    if mn == "imul":
        if len(ops) == 1:
            bits = _op_bits64(ops[0])
            src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            if bits == 8:
                lines.append(f"    {{ int16_t _p = (int16_t)(int8_t)x64_r8l(c, X64_RAX) * (int16_t)(int8_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); int _ov = (_p != (int16_t)(int8_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            elif bits == 16:
                lines.append(f"    {{ int32_t _p = (int32_t)(int16_t)x64_r16(c, X64_RAX) * (int32_t)(int16_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); x64_w16(c, X64_RDX, (uint16_t)((uint32_t)_p >> 16)); int _ov = (_p != (int32_t)(int16_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            elif bits == 32:
                lines.append(f"    {{ int64_t _p = (int64_t)(int32_t)x64_r32(c, X64_RAX) * (int64_t)(int32_t)({src_e}); x64_w32(c, X64_RAX, (uint32_t)_p); x64_w32(c, X64_RDX, (uint32_t)((uint64_t)_p >> 32)); int _ov = (_p != (int64_t)(int32_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            else:
                lines.append(f"    {{ __int128 _p = (__int128)(int64_t)x64_r64(c, X64_RAX) * (__int128)(int64_t)({src_e}); x64_w64(c, X64_RAX, (uint64_t)_p); x64_w64(c, X64_RDX, (uint64_t)((unsigned __int128)_p >> 64)); int _ov = (_p != (__int128)(int64_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        else:
            bits = _op_bits64(ops[0])
            if len(ops) == 2:
                a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
                b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            else:
                a_e, _ = _op_read64(ins, ops[1], force_bits=bits)
                b_e, _ = _op_read64(ins, ops[2], force_bits=bits)
            wb = _op_write64(ins, ops[0], "(uint64_t)_p", force_bits=bits)
            if bits == 64:
                lines.append(f"    {{ __int128 _p = (__int128)(int64_t)({a_e}) * (__int128)(int64_t)({b_e}); {wb} int _ov = (_p != (__int128)(int64_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            else:
                sa = _sext_expr64(a_e, bits)
                sb = _sext_expr64(b_e, bits)
                tr = {16: "(int64_t)(int16_t)_p", 32: "(int64_t)(int32_t)_p"}[bits]
                lines.append(f"    {{ int64_t _p = (int64_t)({sa}) * (int64_t)({sb}); {wb} int _ov = (_p != {tr}); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        return lines, False

    if mn in ("div", "idiv"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        # Divide unsigned magnitudes so even MIN / -1 cannot overflow host C.
        wide = "unsigned __int128" if bits == 64 else "uint64_t"
        n = ("x64_r16(c, X64_RAX)" if bits == 8 else
             f"((({wide})x64_r{bits}(c, X64_RDX) << {bits}) | x64_r{bits}(c, X64_RAX))")
        sign = int(mn == "idiv")
        lines.append(
            f"    {{ {wide} _n = {n}, _d = (uint{bits}_t)({src_e}); "
            f"int _ns = {sign} && (_n >> {bits*2-1}), _ds = {sign} && (_d >> {bits-1}); "
            f"if (_ns) _n = ({wide})(0 - _n) & (((~({wide})0) >> (sizeof({wide})*8 - {2*bits}))); "
            f"if (_ds) _d = (uint{bits}_t)(0 - _d); "
            f"{wide} _limit = (({wide})1 << {bits-sign}) - 1 + (_ns != _ds); "
            f"if (!_d || _n / _d > _limit) {{ c->rip = 0x{ins.address:x}ull; c->halted = 1; "
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->rip; }} return; }} "
            f"uint{bits}_t _q = (uint{bits}_t)(_n / _d), _rem = (uint{bits}_t)(_n % _d); "
            f"if (_ns != _ds) _q = -_q; if (_ns) _rem = -_rem; "
        )
        if bits == 8:
            lines.append("    x64_w8l(c, X64_RAX, _q); x64_w8h(c, X64_RAX, _rem); }")
        else:
            lines.append(f"    x64_w{bits}(c, X64_RAX, _q); x64_w{bits}(c, X64_RDX, _rem); }}")
        return lines, False

    if mn == "in":
        bits = _op_bits64(ops[0])
        port_e, _ = _op_read64(ins, ops[1])
        lines.append("    " + _op_write64(ins, ops[0], f"x64_port_in(c, (uint16_t)({port_e}), {bits // 8})", force_bits=bits))
        return lines, False

    if mn == "out":
        bits = _op_bits64(ops[1])
        port_e, _ = _op_read64(ins, ops[0])
        val_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        lines.append(f"    x64_port_out(c, (uint16_t)({port_e}), (uint32_t)({val_e}), {bits // 8});")
        return lines, False

    if mn in JCC_MAP:
        tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
        lines.append(f"    if ({JCC_MAP[mn]}) {{ {_jump_to64(tgt, leaders, dispatch_fn)} }}")
        lines.append(f"    {_jump_to64(next_va, leaders, dispatch_fn)}")
        return lines, True

    if mn == "jmp":
        if ops[0].type == X.X86_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            lines.append(f"    {_jump_to64(tgt, leaders, dispatch_fn)}")
        else:
            src_e, _ = _op_read64(ins, ops[0], force_bits=64)
            lines.append(f"    c->rip = (uint64_t)({src_e}); JANUS_MUSTTAIL return {dispatch_fn}(c);")
        return lines, True

    if mn == "call":
        if ops[0].type == X.X86_OP_IMM:
            lines.append(f"    x64_push64(c, 0x{next_va:x}ull);")
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            lines.append(f"    {_jump_to64(tgt, leaders, dispatch_fn)}")
        else:
            src_e, _ = _op_read64(ins, ops[0], force_bits=64)
            lines.append(f"    {{ uint64_t _tgt = (uint64_t)({src_e}); x64_push64(c, 0x{next_va:x}ull); c->rip = _tgt; JANUS_MUSTTAIL return {dispatch_fn}(c); }}")
        return lines, True

    # ------------------------------------------------------------------
    # SSE / SSE2 Scalar & Packed Floating-Point and 128-bit SIMD
    # ------------------------------------------------------------------
    def _xmm_idx(op) -> int:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return XMM_REG_MAP[op.reg]
        raise UnsupportedInstructionError(f"Expected XMM register at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str}")

    def _read_xmm128(op) -> Tuple[str, str]:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            i = XMM_REG_MAP[op.reg]
            return f"janus_x64_xmm_lo[{i}]", f"janus_x64_xmm_hi[{i}]"
        if op.type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, op)
            return f"janus_x64_mem_r64(c->bus, {ea})", f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)"
        raise UnsupportedInstructionError(f"Unsupported 128-bit SSE operand at 0x{ins.address:016x}")

    def _read_sse32(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return f"(uint32_t)janus_x64_xmm_lo[{XMM_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"janus_x64_mem_r32(c->bus, {_ea_expr64(ins, op)})"
        raise UnsupportedInstructionError(f"Unsupported 32-bit SSE operand at 0x{ins.address:016x}")

    def _read_sse64(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return f"janus_x64_xmm_lo[{XMM_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"janus_x64_mem_r64(c->bus, {_ea_expr64(ins, op)})"
        raise UnsupportedInstructionError(f"Unsupported 64-bit SSE operand at 0x{ins.address:016x}")

    if mn == "movss" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)janus_x64_mem_r32(c->bus, {_ea_expr64(ins, ops[1])}); janus_x64_xmm_hi[{d}] = 0ull;")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull);")
        else:
            s = _xmm_idx(ops[1])
            lines.append(f"    janus_x64_mem_w32(c->bus, {_ea_expr64(ins, ops[0])}, (uint32_t)janus_x64_xmm_lo[{s}]);")
        return lines, False

    if mn == "movsd" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])}); janus_x64_xmm_hi[{d}] = 0ull;")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_lo[{s}];")
        else:
            s = _xmm_idx(ops[1])
            lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_lo[{s}]);")
        return lines, False

    if mn in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movntdq", "movntps", "movntpd") and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; }}")
        else:
            s = _xmm_idx(ops[1])
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; janus_x64_mem_w64(c->bus, _ea, janus_x64_xmm_lo[{s}]); janus_x64_mem_w64(c->bus, _ea + 8ull, janus_x64_xmm_hi[{s}]); }}")
        return lines, False

    if mn in ("movd", "movq") and len(ops) == 2:
        is_q = (mn == "movq")
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM_REG_MAP:
                s = XMM_REG_MAP[ops[1].reg]
                val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull)"
            else:
                val_e, _ = _op_read64(ins, ops[1], force_bits=64 if is_q else 32)
            lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)({val_e}); janus_x64_xmm_hi[{d}] = 0ull;")
        else:
            s = _xmm_idx(ops[1])
            val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(uint32_t)janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=64 if is_q else 32))
        return lines, False

    if mn in ("movhlps", "movlhps", "movlps", "movhps", "movlpd", "movhpd") and len(ops) == 2:
        if mn == "movhlps":
            d, s = _xmm_idx(ops[0]), _xmm_idx(ops[1])
            lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{s}];")
        elif mn == "movlhps":
            d, s = _xmm_idx(ops[0]), _xmm_idx(ops[1])
            lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_xmm_lo[{s}];")
        elif mn in ("movlps", "movlpd"):
            if ops[0].type == X.X86_OP_REG:
                d = _xmm_idx(ops[0])
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])});")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_lo[{s}]);")
        else:
            if ops[0].type == X.X86_OP_REG:
                d = _xmm_idx(ops[0])
                lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])});")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_hi[{s}]);")
        return lines, False

    if mn in ("xorps", "xorpd", "pxor", "andps", "andpd", "pand", "orps", "orpd", "por", "andnps", "andnpd", "pandn") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("xorps", "xorpd", "pxor"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] ^= _lo; janus_x64_xmm_hi[{d}] ^= _hi; }}")
        elif mn in ("andps", "andpd", "pand"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] &= _lo; janus_x64_xmm_hi[{d}] &= _hi; }}")
        elif mn in ("orps", "orpd", "por"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] |= _lo; janus_x64_xmm_hi[{d}] |= _hi; }}")
        else:
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = (~janus_x64_xmm_lo[{d}]) & _lo; janus_x64_xmm_hi[{d}] = (~janus_x64_xmm_hi[{d}]) & _hi; }}")
        return lines, False

    if mn == "insertps" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        imm = ops[2].imm & 0xFF
        src_lane = (imm >> 6) & 3
        dst_lane = (imm >> 4) & 3
        zmask = imm & 0xF
        if ops[1].type == X.X86_OP_MEM:
            val_e = f"(uint32_t)({_read_sse32(ops[1])})"
        else:
            s = _xmm_idx(ops[1])
            val_e = (
                f"(uint32_t)(janus_x64_xmm_lo[{s}] >> {src_lane * 32})"
                if src_lane < 2
                else f"(uint32_t)(janus_x64_xmm_hi[{s}] >> {(src_lane - 2) * 32})"
            )
        lines.append(
            f"    {{ uint32_t _l[4] = {{ (uint32_t)janus_x64_xmm_lo[{d}], (uint32_t)(janus_x64_xmm_lo[{d}] >> 32), "
            f"(uint32_t)janus_x64_xmm_hi[{d}], (uint32_t)(janus_x64_xmm_hi[{d}] >> 32) }}; "
            f"_l[{dst_lane}] = {val_e}; "
            f"for (int _k = 0; _k < 4; ++_k) {{ if (({zmask}u >> _k) & 1u) _l[_k] = 0u; }} "
            f"janus_x64_xmm_lo[{d}] = (uint64_t)_l[0] | ((uint64_t)_l[1] << 32); "
            f"janus_x64_xmm_hi[{d}] = (uint64_t)_l[2] | ((uint64_t)_l[3] << 32); }}"
        )
        return lines, False

    if mn in ("roundss", "roundsd", "roundps", "roundpd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        imm = ops[2].imm & 3
        def _round_expr(v: str, is_f64: bool) -> str:
            lim = "4503599627370496.0" if is_f64 else "8388608.0f"
            typ = "double" if is_f64 else "float"
            ityp = "int64_t" if is_f64 else "int32_t"
            if imm == 1:  # floor (-inf)
                return f"((({v}) != ({v}) || ({v}) >= {lim} || ({v}) <= -{lim}) ? ({v}) : (({typ})({ityp})({v}) > ({v}) ? ({typ})(({ityp})({v}) - 1) : ({typ})({ityp})({v})))"
            if imm == 2:  # ceil (+inf)
                return f"((({v}) != ({v}) || ({v}) >= {lim} || ({v}) <= -{lim}) ? ({v}) : (({typ})({ityp})({v}) < ({v}) ? ({typ})(({ityp})({v}) + 1) : ({typ})({ityp})({v})))"
            if imm == 3:  # trunc (toward zero)
                return f"((({v}) != ({v}) || ({v}) >= {lim} || ({v}) <= -{lim}) ? ({v}) : ({typ})({ityp})({v}))"
            # imm == 0: round to nearest even
            return (
                f"((({v}) != ({v}) || ({v}) >= {lim} || ({v}) <= -{lim}) ? ({v}) : "
                f"((({v}) >= 0) ? (({typ})((({v}) + {lim}) - {lim})) : (({typ})((({v}) - {lim}) + {lim}))))"
            )
        if mn == "roundss":
            sb = _read_sse32(ops[1])
            expr = _round_expr("_b", False)
            lines.append(
                f"    {{ float _b = x64_u32_f32({sb}); uint32_t _ru = x64_f32_u32({expr}); "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_ru; }}"
            )
        elif mn == "roundsd":
            sb = _read_sse64(ops[1])
            expr = _round_expr("_b", True)
            lines.append(f"    {{ double _b = x64_u64_f64({sb}); janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); }}")
        elif mn == "roundps":
            lo_e, hi_e = _read_xmm128(ops[1])
            expr = _round_expr("_b", False)
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ float _b = x64_u32_f32((uint32_t)(((_k < 2) ? _slo : _shi) >> ((_k & 1) * 32))); "
                f"uint32_t _ru = x64_f32_u32({expr}); "
                f"if (_k < 2) _rlo |= ((uint64_t)_ru) << (_k * 32); else _rhi |= ((uint64_t)_ru) << ((_k - 2) * 32); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lo_e, hi_e = _read_xmm128(ops[1])
            expr = _round_expr("_b", True)
            lines.append(
                f"    {{ double _b0 = x64_u64_f64({lo_e}), _b1 = x64_u64_f64({hi_e}); "
                f"double _b = _b0; janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); "
                f"_b = _b1; janus_x64_xmm_hi[{d}] = x64_f64_u64({expr}); }}"
            )
        return lines, False

    if mn in ("addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse32(ops[1])
        if mn == "sqrtss":
            expr = "x64_sqrt_f32(_b)"
        elif mn in ("minss", "maxss"):
            sym = "<" if mn == "minss" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _b = x64_u32_f32({sb}); "
            f"uint32_t _ru = x64_f32_u32({expr}); "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_ru; }}"
        )
        return lines, False

    if mn in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "sqrtsd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse64(ops[1])
        if mn == "sqrtsd":
            expr = "x64_sqrt_f64(_b)"
        elif mn in ("minsd", "maxsd"):
            sym = "<" if mn == "minsd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64({sb}); "
            f"janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sqrtps":
            expr = "x64_sqrt_f32(_b)"
        elif mn in ("minps", "maxps"):
            sym = "<" if mn == "minps" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
            f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
            f"float _a = x64_u32_f32(x64_xmm_r32({d}u, _l)), _b = x64_u32_f32(_bu); "
            f"x64_xmm_w32({d}u, _l, x64_f32_u32({expr})); }} }}"
        )
        return lines, False

    if mn in ("addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sqrtpd":
            expr = "x64_sqrt_f64(_b)"
        elif mn in ("minpd", "maxpd"):
            sym = "<" if mn == "minpd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addpd": "+", "subpd": "-", "mulpd": "*", "divpd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64(_slo); janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); "
            f"_a = x64_u64_f64(janus_x64_xmm_hi[{d}]); _b = x64_u64_f64(_shi); janus_x64_xmm_hi[{d}] = x64_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("ucomiss", "comiss") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse32(ops[1])
        lines.append(f"    x64_ucomi_flags(c, (double)x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), (double)x64_u32_f32({sb}));")
        return lines, False

    if mn in ("ucomisd", "comisd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse64(ops[1])
        lines.append(f"    x64_ucomi_flags(c, x64_u64_f64(janus_x64_xmm_lo[{d}]), x64_u64_f64({sb}));")
        return lines, False

    if mn in ("cvtsi2ss", "cvtsi2sd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        sval = f"(int64_t)({src_e})" if bits == 64 else f"(int32_t)(uint32_t)({src_e})"
        if mn == "cvtsi2ss":
            lines.append(
                f"    {{ uint32_t _u = x64_f32_u32((float)({sval})); "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
            )
        else:
            lines.append(f"    janus_x64_xmm_lo[{d}] = x64_f64_u64((double)({sval}));")
        return lines, False

    if mn in ("cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si") and len(ops) == 2:
        bits = _op_bits64(ops[0])
        is_d = mn in ("cvttsd2si", "cvtsd2si")
        src_f = f"x64_u64_f64({_read_sse64(ops[1])})" if is_d else f"(double)x64_u32_f32({_read_sse32(ops[1])})"
        conv = f"x64_cvt_int(c, ({src_f}), {bits}, {int('cvtt' in mn)})"
        lines.append("    " + _op_write64(ins, ops[0], conv, force_bits=bits))
        return lines, False

    if mn == "cvtss2sd" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lines.append(f"    janus_x64_xmm_lo[{d}] = x64_f64_u64((double)x64_u32_f32({_read_sse32(ops[1])}));")
        return lines, False

    if mn == "cvtsd2ss" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lines.append(
            f"    {{ uint32_t _u = x64_f32_u32((float)x64_u64_f64({_read_sse64(ops[1])})); "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
        )
        return lines, False

    if mn in ("shufps", "pshufd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "pshufd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; uint32_t _s[4] = {{ "
                f"(uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_s[{imm & 3}] | ((uint64_t)_s[{(imm >> 2) & 3}] << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_s[{(imm >> 4) & 3}] | ((uint64_t)_s[{(imm >> 6) & 3}] << 32); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"uint32_t _a[4] = {{ (uint32_t)_dlo, (uint32_t)(_dlo >> 32), (uint32_t)_dhi, (uint32_t)(_dhi >> 32) }}; "
                f"uint32_t _b[4] = {{ (uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_a[{imm & 3}] | ((uint64_t)_a[{(imm >> 2) & 3}] << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_b[{(imm >> 4) & 3}] | ((uint64_t)_b[{(imm >> 6) & 3}] << 32); }}"
            )
        return lines, False

    if mn in ("unpcklps", "unpckhps", "punpckldq", "punpckhdq", "unpcklpd", "unpckhpd", "punpcklqdq", "punpckhqdq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("unpcklpd", "punpcklqdq"):
            lines.append(f"    janus_x64_xmm_hi[{d}] = {lo_e};")
        elif mn in ("unpckhpd", "punpckhqdq"):
            lines.append(f"    {{ uint64_t _shi = {hi_e}; janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{d}]; janus_x64_xmm_hi[{d}] = _shi; }}")
        elif mn in ("unpcklps", "punpckldq"):
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = (_dlo & 0xFFFFFFFFull) | ((_slo & 0xFFFFFFFFull) << 32); "
                f"janus_x64_xmm_hi[{d}] = (_dlo >> 32) | ((_slo >> 32) << 32); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dhi = janus_x64_xmm_hi[{d}], _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (_dhi & 0xFFFFFFFFull) | ((_shi & 0xFFFFFFFFull) << 32); "
                f"janus_x64_xmm_hi[{d}] = (_dhi >> 32) | ((_shi >> 32) << 32); }}"
            )
        return lines, False

    if mn in ("pslld", "psrld", "psrad", "psllq", "psrlq", "pslldq", "psrldq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if ops[1].type == X.X86_OP_IMM:
            sh = ops[1].imm & 0xFF
            if mn == "pslldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_xmm_lo[{d}] << {(bsh - 8) * 8}u; janus_x64_xmm_lo[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] << {bsh * 8}u) | (janus_x64_xmm_lo[{d}] >> {(8 - bsh) * 8}u); janus_x64_xmm_lo[{d}] <<= {bsh * 8}u;")
            elif mn == "psrldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{d}] >> {(bsh - 8) * 8}u; janus_x64_xmm_hi[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] >> {bsh * 8}u) | (janus_x64_xmm_hi[{d}] << {(8 - bsh) * 8}u); janus_x64_xmm_hi[{d}] >>= {bsh * 8}u;")
            elif mn in ("psllq", "psrlq"):
                if sh >= 64:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                else:
                    op_s = "<<" if mn == "psllq" else ">>"
                    lines.append(f"    janus_x64_xmm_lo[{d}] {op_s}= {sh}u; janus_x64_xmm_hi[{d}] {op_s}= {sh}u;")
            else:
                if sh >= 32:
                    if mn == "psrad":
                        lines.append(
                            f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, ((int32_t)x64_xmm_r32({d}u, _l) < 0) ? 0xFFFFFFFFu : 0u);"
                        )
                    else:
                        lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif mn == "pslld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, x64_xmm_r32({d}u, _l) << {sh}u);")
                elif mn == "psrld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, x64_xmm_r32({d}u, _l) >> {sh}u);")
                else:
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, (uint32_t)((int32_t)x64_xmm_r32({d}u, _l) >> {sh}u));")
            return lines, False

    if mn in ("paddd", "psubd", "paddq", "psubq", "pmulld") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("paddq", "psubq"):
            sym = "+" if mn == "paddq" else "-"
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = (uint64_t)(janus_x64_xmm_lo[{d}] {sym} _lo); janus_x64_xmm_hi[{d}] = (uint64_t)(janus_x64_xmm_hi[{d}] {sym} _hi); }}")
        else:
            sym = {"paddd": "+", "psubd": "-", "pmulld": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)(x64_xmm_r32({d}u, _l) {sym} _bu)); }} }}"
            )
        return lines, False

    if mn in ("cvtdq2ps", "cvttps2dq", "cvtps2dq", "cvtps2pd", "cvtpd2ps", "cvtdq2pd", "cvttpd2dq", "cvtpd2dq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "cvtdq2ps":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"int32_t _iv = (int32_t)(uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, x64_f32_u32((float)_iv)); }} }}"
            )
        elif mn in ("cvttps2dq", "cvtps2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _fu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)(int32_t)x64_u32_f32(_fu)); }} }}"
            )
        elif mn == "cvtdq2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64((double)(int32_t)(uint32_t)_slo); "
                f"janus_x64_xmm_hi[{d}] = x64_f64_u64((double)(int32_t)(uint32_t)(_slo >> 32)); }}"
            )
        elif mn in ("cvttpd2dq", "cvtpd2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)(uint32_t)(int32_t)x64_u64_f64(_slo) | ((uint64_t)(uint32_t)(int32_t)x64_u64_f64(_shi) << 32); "
                f"janus_x64_xmm_hi[{d}] = 0ull; }}"
            )
        elif mn == "cvtps2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64((double)x64_u32_f32((uint32_t)_slo)); "
                f"janus_x64_xmm_hi[{d}] = x64_f64_u64((double)x64_u32_f32((uint32_t)(_slo >> 32))); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)x64_f32_u32((float)x64_u64_f64(_slo)) | ((uint64_t)x64_f32_u32((float)x64_u64_f64(_shi)) << 32); "
                f"janus_x64_xmm_hi[{d}] = 0ull; }}"
            )
        return lines, False

    if mn in ("cmpps", "cmppd", "cmpss", "cmpsd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        imm = ops[2].imm & 7
        cmp_ops = {
            0: "(_a == _b)", 1: "(_a < _b)", 2: "(_a <= _b)", 3: "(_a != _a || _b != _b)",
            4: "(_a != _b)", 5: "!(_a < _b)", 6: "!(_a <= _b)", 7: "(_a == _a && _b == _b)",
        }[imm]
        if mn == "cmpss":
            sb = _read_sse32(ops[1])
            lines.append(
                f"    {{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _b = x64_u32_f32({sb}); "
                f"uint32_t _m = ({cmp_ops}) ? 0xFFFFFFFFu : 0u; "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_m; }}"
            )
        elif mn == "cmpsd":
            sb = _read_sse64(ops[1])
            lines.append(
                f"    {{ double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64({sb}); "
                f"janus_x64_xmm_lo[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif mn == "cmpps":
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"float _a = x64_u32_f32(x64_xmm_r32({d}u, _l)), _b = x64_u32_f32(_bu); "
                f"x64_xmm_w32({d}u, _l, ({cmp_ops}) ? 0xFFFFFFFFu : 0u); }} }}"
            )
        else:
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64(_slo); janus_x64_xmm_lo[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"_a = x64_u64_f64(janus_x64_xmm_hi[{d}]); _b = x64_u64_f64(_shi); janus_x64_xmm_hi[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        return lines, False

    # ------------------------------------------------------------------
    # x87 Floating-Point Unit (FPU) Stack Operations
    # ------------------------------------------------------------------
    def _st_idx(op) -> int:
        if op.type == X.X86_OP_REG and op.reg in ST_REG_MAP:
            return ST_REG_MAP[op.reg]
        raise UnsupportedInstructionError(f"Expected ST(i) register at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str}")

    def _f87_read_mem(op) -> str:
        ea = _ea_expr64(ins, op)
        if op.size == 4:
            return f"(double)x64_u32_f32(janus_x64_mem_r32(c->bus, {ea}))"
        if op.size == 8:
            return f"x64_u64_f64(janus_x64_mem_r64(c->bus, {ea}))"
        if op.size == 10:
            return f"x64_f80_to_f64(janus_x64_mem_r64(c->bus, {ea}), janus_x64_mem_r16(c->bus, ({ea}) + 8ull))"
        raise UnsupportedInstructionError(f"Unsupported x87 memory size {op.size} at 0x{ins.address:016x}")

    if mn == "fld" and len(ops) == 1:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in ST_REG_MAP:
            lines.append(f"    x64_f87_push(*x64_f87_reg({ST_REG_MAP[ops[0].reg]}u));")
        else:
            lines.append(f"    x64_f87_push({_f87_read_mem(ops[0])});")
        return lines, False
    if mn == "fldz":
        lines.append("    x64_f87_push(0.0);")
        return lines, False
    if mn == "fld1":
        lines.append("    x64_f87_push(1.0);")
        return lines, False
    if mn == "fldpi":
        lines.append("    x64_f87_push(3.14159265358979323846);")
        return lines, False
    if mn == "fild" and len(ops) == 1:
        ea = _ea_expr64(ins, ops[0])
        if ops[0].size == 2:
            lines.append(f"    x64_f87_push((double)(int16_t)janus_x64_mem_r16(c->bus, {ea}));")
        elif ops[0].size == 4:
            lines.append(f"    x64_f87_push((double)(int32_t)janus_x64_mem_r32(c->bus, {ea}));")
        elif ops[0].size == 8:
            lines.append(f"    x64_f87_push((double)(int64_t)janus_x64_mem_r64(c->bus, {ea}));")
        else:
            raise UnsupportedInstructionError(f"Unsupported fild size {ops[0].size}")
        return lines, False
    if mn in ("fst", "fstp") and len(ops) == 1:
        pop_e = "x64_f87_pop()" if mn == "fstp" else "(*x64_f87_reg(0u))"
        if ops[0].type == X.X86_OP_REG and ops[0].reg in ST_REG_MAP:
            si = ST_REG_MAP[ops[0].reg]
            if mn == "fstp":
                lines.append(f"    {{ double _v = *x64_f87_reg(0u); *x64_f87_reg({si}u) = _v; (void)x64_f87_pop(); }}")
            else:
                lines.append(f"    *x64_f87_reg({si}u) = *x64_f87_reg(0u);")
        else:
            ea = _ea_expr64(ins, ops[0])
            if ops[0].size == 4:
                lines.append(f"    janus_x64_mem_w32(c->bus, {ea}, x64_f32_u32((float)({pop_e})));")
            elif ops[0].size == 8:
                lines.append(f"    janus_x64_mem_w64(c->bus, {ea}, x64_f64_u64({pop_e}));")
            elif ops[0].size == 10:
                lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _m = 0ull; uint16_t _se = 0u; x64_f64_to_f80({pop_e}, &_m, &_se); janus_x64_mem_w64(c->bus, _ea, _m); janus_x64_mem_w16(c->bus, _ea + 8ull, _se); }}")
            else:
                raise UnsupportedInstructionError(f"Unsupported fst/fstp size {ops[0].size}")
        return lines, False
    if mn in ("fist", "fistp", "fisttp") and len(ops) == 1:
        pop_e = "x64_f87_pop()" if mn in ("fistp", "fisttp") else "(*x64_f87_reg(0u))"
        ea = _ea_expr64(ins, ops[0])
        if ops[0].size == 2:
            lines.append(f"    janus_x64_mem_w16(c->bus, {ea}, (uint16_t)(int16_t)({pop_e}));")
        elif ops[0].size == 4:
            lines.append(f"    janus_x64_mem_w32(c->bus, {ea}, (uint32_t)(int32_t)({pop_e}));")
        elif ops[0].size == 8:
            lines.append(f"    janus_x64_mem_w64(c->bus, {ea}, (uint64_t)(int64_t)({pop_e}));")
        else:
            raise UnsupportedInstructionError(f"Unsupported fist size {ops[0].size}")
        return lines, False
    if mn in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
        pop_after = mn.endswith("p")
        base_op = mn[:-1] if pop_after else mn
        sym = {"fadd": "+", "fsub": "-", "fsubr": "-", "fmul": "*", "fdiv": "/", "fdivr": "/"}[base_op]
        rev = base_op in ("fsubr", "fdivr")
        if len(ops) == 0:
            lhs = "*x64_f87_reg(1u)"
            rhs = "*x64_f87_reg(0u)"
            expr = f"({rhs} {sym} {lhs})" if rev else f"({lhs} {sym} {rhs})"
            lines.append(f"    *x64_f87_reg(1u) = {expr};" + (" (void)x64_f87_pop();" if pop_after else ""))
        elif len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
            mv = _f87_read_mem(ops[0])
            expr = f"({mv} {sym} *x64_f87_reg(0u))" if rev else f"(*x64_f87_reg(0u) {sym} {mv})"
            lines.append(f"    *x64_f87_reg(0u) = {expr};")
        elif len(ops) == 1 and ops[0].type == X.X86_OP_REG:
            si = _st_idx(ops[0])
            if ins.raw and ins.raw[0] == 0xD8:
                # D8 C0..FF: ST(0) <- ST(0) op ST(i) (or ST(i) op ST(0) for reverse ops)
                expr = f"(*x64_f87_reg({si}u) {sym} *x64_f87_reg(0u))" if rev else f"(*x64_f87_reg(0u) {sym} *x64_f87_reg({si}u))"
                lines.append(f"    *x64_f87_reg(0u) = {expr};" + (" (void)x64_f87_pop();" if pop_after else ""))
            else:
                # DC / DE: ST(i) <- ST(i) op ST(0)
                expr = f"(*x64_f87_reg(0u) {sym} *x64_f87_reg({si}u))" if rev else f"(*x64_f87_reg({si}u) {sym} *x64_f87_reg(0u))"
                lines.append(f"    *x64_f87_reg({si}u) = {expr};" + (" (void)x64_f87_pop();" if pop_after else ""))
        else:
            di, si = _st_idx(ops[0]), _st_idx(ops[1])
            expr = f"(*x64_f87_reg({si}u) {sym} *x64_f87_reg({di}u))" if rev else f"(*x64_f87_reg({di}u) {sym} *x64_f87_reg({si}u))"
            lines.append(f"    *x64_f87_reg({di}u) = {expr};" + (" (void)x64_f87_pop();" if pop_after else ""))
        return lines, False
    if mn == "fabs":
        lines.append("    { double _v = *x64_f87_reg(0u); *x64_f87_reg(0u) = (_v < 0.0) ? -_v : _v; }")
        return lines, False
    if mn == "fchs":
        lines.append("    *x64_f87_reg(0u) = -(*x64_f87_reg(0u));")
        return lines, False
    if mn == "fsqrt":
        lines.append("    *x64_f87_reg(0u) = x64_sqrt_f64(*x64_f87_reg(0u));")
        return lines, False
    if mn == "fxch":
        if ins.raw and len(ins.raw) >= 2 and ins.raw[0] == 0xD9 and 0xC8 <= ins.raw[1] <= 0xCF:
            si = ins.raw[1] & 7
        else:
            si = _st_idx(ops[-1]) if ops else 1
        lines.append(f"    {{ double _t = *x64_f87_reg(0u); *x64_f87_reg(0u) = *x64_f87_reg({si}u); *x64_f87_reg({si}u) = _t; }}")
        return lines, False
    if mn in ("fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"):
        si = _st_idx(ops[1]) if len(ops) == 2 else (_st_idx(ops[0]) if len(ops) == 1 else 1)
        lines.append(f"    x64_ucomi_flags(c, *x64_f87_reg(0u), *x64_f87_reg({si}u));" + (" (void)x64_f87_pop();" if "p" in mn else ""))
        return lines, False
    if mn in ("fnstcw", "fstcw") and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        lines.append(f"    janus_x64_mem_w16(c->bus, {_ea_expr64(ins, ops[0])}, (c->fp_cw_set ? janus_x64_fcw : 0x037Fu));")
        return lines, False
    if mn in ("fnstenv", "fstenv") and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        ea = _ea_expr64(ins, ops[0])
        lines.append(
            f"    {{ uint64_t _ea = {ea}; for (uint64_t _i = 0u; _i < 28u; _i += 4u) janus_x64_mem_w32(c->bus, _ea + _i, 0u); "
            f"janus_x64_mem_w16(c->bus, _ea, (c->fp_cw_set ? janus_x64_fcw : 0x037Fu)); janus_x64_mem_w16(c->bus, _ea + 8u, 0xFFFFu); }}"
        )
        return lines, False
    if mn == "fldcw" and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        lines.append(f"    c->fp_cw_set = 1u; janus_x64_fcw = janus_x64_mem_r16(c->bus, {_ea_expr64(ins, ops[0])});")
        return lines, False
    if mn in ("fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"):
        rhs = _f87_read_mem(ops[0]) if (ops and ops[0].type == X.X86_OP_MEM) else f"*x64_f87_reg({_st_idx(ops[0]) if ops else 1}u)"
        pops = " (void)x64_f87_pop(); (void)x64_f87_pop();" if mn.endswith("pp") else (" (void)x64_f87_pop();" if mn.endswith("p") else "")
        lines.append(
            f"    {{ double _a = *x64_f87_reg(0u), _b = {rhs}; janus_x64_fsw &= (uint16_t)~0x4500u; "
            f"if (_a != _a || _b != _b) janus_x64_fsw |= 0x4500u; else if (_a == _b) janus_x64_fsw |= 0x4000u; else if (_a < _b) janus_x64_fsw |= 0x0100u; }}"
            + pops
        )
        return lines, False
    if mn in ("fnstsw", "fstsw") and len(ops) == 1:
        lines.append("    " + _op_write64(ins, ops[0], "janus_x64_fsw", force_bits=16))
        return lines, False
    if mn in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr") and len(ops) == 1:
        ea = _ea_expr64(ins, ops[0])
        if ops[0].size == 2:
            mv = f"(double)(int16_t)janus_x64_mem_r16(c->bus, {ea})"
        elif ops[0].size == 4:
            mv = f"(double)(int32_t)janus_x64_mem_r32(c->bus, {ea})"
        else:
            raise UnsupportedInstructionError(f"Unsupported {mn} size {ops[0].size}")
        sym = {"fiadd": "+", "fisub": "-", "fisubr": "-", "fimul": "*", "fidiv": "/", "fidivr": "/"}[mn]
        expr = f"({mv} {sym} *x64_f87_reg(0u))" if mn in ("fisubr", "fidivr") else f"(*x64_f87_reg(0u) {sym} {mv})"
        lines.append(f"    *x64_f87_reg(0u) = {expr};")
        return lines, False
    if mn in ("fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu") and len(ops) == 2:
        cc_map = {
            "fcmovb": "x64_cc_b(c)", "fcmove": "x64_cc_e(c)", "fcmovbe": "x64_cc_be(c)", "fcmovu": "x64_cc_p(c)",
            "fcmovnb": "(!x64_cc_b(c))", "fcmovne": "(!x64_cc_e(c))", "fcmovnbe": "(!x64_cc_be(c))", "fcmovnu": "(!x64_cc_p(c))",
        }
        si = _st_idx(ops[1])
        lines.append(f"    if ({cc_map[mn]}) {{ *x64_f87_reg(0u) = *x64_f87_reg({si}u); }}")
        return lines, False

    # ------------------------------------------------------------------
    # AVX / AVX2 & FMA3 128-bit / 256-bit Vector Operations
    # ------------------------------------------------------------------
    def _vec_reg_info(op) -> Tuple[int, bool]:
        if op.type == X.X86_OP_REG:
            if op.reg in YMM_REG_MAP:
                return YMM_REG_MAP[op.reg], True
            if op.reg in XMM_REG_MAP:
                return XMM_REG_MAP[op.reg], False
        raise UnsupportedInstructionError(f"Expected XMM/YMM register at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str}")

    def _read_vec_lanes(op, is_ymm: bool) -> Tuple[str, str, str, str]:
        if op.type == X.X86_OP_REG:
            idx, _ = _vec_reg_info(op)
            if is_ymm:
                return (f"janus_x64_xmm_lo[{idx}]", f"janus_x64_xmm_hi[{idx}]",
                        f"janus_x64_ymm_hi_lo[{idx}]", f"janus_x64_ymm_hi_hi[{idx}]")
            return (f"janus_x64_xmm_lo[{idx}]", f"janus_x64_xmm_hi[{idx}]", "0ull", "0ull")
        if op.type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, op)
            if is_ymm:
                return (f"janus_x64_mem_r64(c->bus, {ea})", f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)",
                        f"janus_x64_mem_r64(c->bus, ({ea}) + 16ull)", f"janus_x64_mem_r64(c->bus, ({ea}) + 24ull)")
            return (f"janus_x64_mem_r64(c->bus, {ea})", f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)", "0ull", "0ull")
        raise UnsupportedInstructionError(f"Unsupported AVX operand at 0x{ins.address:016x}")

    if mn in ("vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovdqa", "vmovdqu") and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG:
            d, is_y = _vec_reg_info(ops[0])
            w0, w1, w2, w3 = _read_vec_lanes(ops[1], is_y)
            lines.append(f"    {{ uint64_t _w0 = {w0}, _w1 = {w1}, _w2 = {w2}, _w3 = {w3}; janus_x64_xmm_lo[{d}] = _w0; janus_x64_xmm_hi[{d}] = _w1; janus_x64_ymm_hi_lo[{d}] = _w2; janus_x64_ymm_hi_hi[{d}] = _w3; }}")
        else:
            s, is_y = _vec_reg_info(ops[1])
            ea = _ea_expr64(ins, ops[0])
            if is_y:
                lines.append(f"    {{ uint64_t _ea = {ea}; janus_x64_mem_w64(c->bus, _ea, janus_x64_xmm_lo[{s}]); janus_x64_mem_w64(c->bus, _ea + 8ull, janus_x64_xmm_hi[{s}]); janus_x64_mem_w64(c->bus, _ea + 16ull, janus_x64_ymm_hi_lo[{s}]); janus_x64_mem_w64(c->bus, _ea + 24ull, janus_x64_ymm_hi_hi[{s}]); }}")
            else:
                lines.append(f"    {{ uint64_t _ea = {ea}; janus_x64_mem_w64(c->bus, _ea, janus_x64_xmm_lo[{s}]); janus_x64_mem_w64(c->bus, _ea + 8ull, janus_x64_xmm_hi[{s}]); }}")
        return lines, False

    if mn in ("vmovss", "vmovsd") and len(ops) in (2, 3):
        is_d = (mn == "vmovsd")
        if len(ops) == 2:
            if ops[0].type == X.X86_OP_REG:
                d = _xmm_idx(ops[0])
                v_e = f"janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])})" if is_d else f"(uint64_t)janus_x64_mem_r32(c->bus, {_ea_expr64(ins, ops[1])})"
                lines.append(f"    janus_x64_xmm_lo[{d}] = {v_e}; janus_x64_xmm_hi[{d}] = 0ull; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;")
            else:
                s = _xmm_idx(ops[1])
                if is_d:
                    lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_lo[{s}]);")
                else:
                    lines.append(f"    janus_x64_mem_w32(c->bus, {_ea_expr64(ins, ops[0])}, (uint32_t)janus_x64_xmm_lo[{s}]);")
        else:
            d, s1, s2 = _xmm_idx(ops[0]), _xmm_idx(ops[1]), _xmm_idx(ops[2])
            if is_d:
                lines.append(f"    {{ uint64_t _lo = janus_x64_xmm_lo[{s2}], _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
            else:
                lines.append(f"    {{ uint64_t _lo = (janus_x64_xmm_lo[{s1}] & 0xFFFFFFFF00000000ull) | (janus_x64_xmm_lo[{s2}] & 0xFFFFFFFFull), _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        return lines, False

    if mn in ("vmovd", "vmovq") and len(ops) == 2:
        is_q = (mn == "vmovq")
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM_REG_MAP:
                s = XMM_REG_MAP[ops[1].reg]
                val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull)"
            else:
                val_e, _ = _op_read64(ins, ops[1], force_bits=64 if is_q else 32)
            lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)({val_e}); janus_x64_xmm_hi[{d}] = 0ull; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;")
        else:
            s = _xmm_idx(ops[1])
            val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(uint32_t)janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=64 if is_q else 32))
        return lines, False

    if mn in ("vbroadcastss", "vbroadcastsd", "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq") and len(ops) == 2:
        d, is_y = _vec_reg_info(ops[0])
        is_64 = mn in ("vbroadcastsd", "vpbroadcastq")
        if ops[1].type == X.X86_OP_REG:
            s = _xmm_idx(ops[1])
            if mn == "vpbroadcastb":
                src_e = f"(uint8_t)janus_x64_xmm_lo[{s}]"
            elif mn == "vpbroadcastw":
                src_e = f"(uint16_t)janus_x64_xmm_lo[{s}]"
            elif is_64:
                src_e = f"janus_x64_xmm_lo[{s}]"
            else:
                src_e = f"(uint32_t)janus_x64_xmm_lo[{s}]"
        else:
            ea = _ea_expr64(ins, ops[1])
            if mn == "vpbroadcastb":
                src_e = f"janus_x64_mem_r8(c->bus, {ea})"
            elif mn == "vpbroadcastw":
                src_e = f"janus_x64_mem_r16(c->bus, {ea})"
            elif is_64:
                src_e = f"janus_x64_mem_r64(c->bus, {ea})"
            else:
                src_e = f"janus_x64_mem_r32(c->bus, {ea})"
        if mn == "vpbroadcastb":
            hi_set = f"janus_x64_ymm_hi_lo[{d}] = _w; janus_x64_ymm_hi_hi[{d}] = _w;" if is_y else f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;"
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint8_t)({src_e}); uint64_t _w = _v * 0x0101010101010101ull; janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_set} }}")
        elif mn == "vpbroadcastw":
            hi_set = f"janus_x64_ymm_hi_lo[{d}] = _w; janus_x64_ymm_hi_hi[{d}] = _w;" if is_y else f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;"
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint16_t)({src_e}); uint64_t _w = _v | (_v << 16) | (_v << 32) | (_v << 48); janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_set} }}")
        elif is_64:
            hi_set = f"janus_x64_ymm_hi_lo[{d}] = _v; janus_x64_ymm_hi_hi[{d}] = _v;" if is_y else f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;"
            lines.append(f"    {{ uint64_t _v = {src_e}; janus_x64_xmm_lo[{d}] = _v; janus_x64_xmm_hi[{d}] = _v; {hi_set} }}")
        else:
            hi_set = f"janus_x64_ymm_hi_lo[{d}] = _w; janus_x64_ymm_hi_hi[{d}] = _w;" if is_y else f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;"
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint32_t)({src_e}); uint64_t _w = _v | (_v << 32); janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_set} }}")
        return lines, False

    if mn in ("vxorps", "vxorpd", "vpxor", "vandps", "vandpd", "vpand", "vorps", "vorpd", "vpor", "vandnps", "vandnpd", "vpandn") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        op_s = "^" if mn in ("vxorps", "vxorpd", "vpxor") else ("&" if mn in ("vandps", "vandpd", "vpand") else ("|" if mn in ("vorps", "vorpd", "vpor") else "andn"))
        def _bin(x: str, y: str) -> str:
            return f"((~({x})) & ({y}))" if op_s == "andn" else f"(({x}) {op_s} ({y}))"
        lines.append(
            f"    {{ uint64_t _a0={a0},_a1={a1},_a2={a2},_a3={a3},_b0={b0},_b1={b1},_b2={b2},_b3={b3}; "
            f"janus_x64_xmm_lo[{d}] = {_bin('_a0','_b0')}; janus_x64_xmm_hi[{d}] = {_bin('_a1','_b1')}; "
            f"janus_x64_ymm_hi_lo[{d}] = {'0ull' if not is_y else _bin('_a2','_b2')}; "
            f"janus_x64_ymm_hi_hi[{d}] = {'0ull' if not is_y else _bin('_a3','_b3')}; }}"
        )
        return lines, False

    if mn in ("vaddps", "vsubps", "vmulps", "vdivps", "vminps", "vmaxps") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        nlanes = 8 if is_y else 4
        expr = "(_a < _b ? _a : _b)" if mn == "vminps" else ("(_a > _b ? _a : _b)" if mn == "vmaxps" else f"(_a {{'vaddps':'+','vsubps':'-','vmulps':'*','vdivps':'/'}}['{mn}'] _b)")
        sym_map = {"vaddps": "+", "vsubps": "-", "vmulps": "*", "vdivps": "/"}
        if mn in sym_map:
            expr = f"(_a {sym_map[mn]} _b)"
        lines.append(
            f"    {{ uint64_t _aw[4] = {{{a0},{a1},{a2},{a3}}}, _bw[4] = {{{b0},{b1},{b2},{b3}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) {{ "
            f"float _a = x64_u32_f32((uint32_t)(_aw[_l >> 1] >> ((_l & 1u) * 32u))); "
            f"float _b = x64_u32_f32((uint32_t)(_bw[_l >> 1] >> ((_l & 1u) * 32u))); "
            f"x64_ymm_w32({d}u, _l, x64_f32_u32({expr})); }} }}"
        )
        return lines, False

    if mn in ("vaddpd", "vsubpd", "vmulpd", "vdivpd", "vminpd", "vmaxpd") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        nlanes = 4 if is_y else 2
        sym_map = {"vaddpd": "+", "vsubpd": "-", "vmulpd": "*", "vdivpd": "/"}
        expr = f"(_a {sym_map[mn]} _b)" if mn in sym_map else ("(_a < _b ? _a : _b)" if mn == "vminpd" else "(_a > _b ? _a : _b)")
        lines.append(
            f"    {{ uint64_t _aw[4] = {{{a0},{a1},{a2},{a3}}}, _bw[4] = {{{b0},{b1},{b2},{b3}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) {{ "
            f"double _a = x64_u64_f64(_aw[_l]), _b = x64_u64_f64(_bw[_l]); "
            f"x64_ymm_w64({d}u, _l, x64_f64_u64({expr})); }} }}"
        )
        return lines, False

    if mn in ("vaddss", "vsubss", "vmulss", "vdivss", "vminss", "vmaxss",
              "vaddsd", "vsubsd", "vmulsd", "vdivsd", "vminsd", "vmaxsd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        s1 = _xmm_idx(ops[1])
        is_d = mn.endswith("sd")
        sym_map = {"vadd": "+", "vsub": "-", "vmul": "*", "vdiv": "/"}
        k = mn[:-2]
        if is_d:
            sb = _read_sse64(ops[2])
            expr = f"(_a {sym_map[k]} _b)" if k in sym_map else ("(_a < _b ? _a : _b)" if k == "vmin" else "(_a > _b ? _a : _b)")
            lines.append(
                f"    {{ double _a = x64_u64_f64(janus_x64_xmm_lo[{s1}]), _b = x64_u64_f64({sb}); "
                f"uint64_t _hi = janus_x64_xmm_hi[{s1}]; "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); janus_x64_xmm_hi[{d}] = _hi; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
            )
        else:
            sb = _read_sse32(ops[2])
            expr = f"(_a {sym_map[k]} _b)" if k in sym_map else ("(_a < _b ? _a : _b)" if k == "vmin" else "(_a > _b ? _a : _b)")
            lines.append(
                f"    {{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{s1}]), _b = x64_u32_f32({sb}); "
                f"uint64_t _lo = (janus_x64_xmm_lo[{s1}] & 0xFFFFFFFF00000000ull) | (uint64_t)x64_f32_u32({expr}); "
                f"uint64_t _hi = janus_x64_xmm_hi[{s1}]; "
                f"janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
            )
        return lines, False

    if mn in ("vfmadd132ps", "vfmadd213ps", "vfmadd231ps", "vfmsub132ps", "vfmsub213ps", "vfmsub231ps",
              "vfnmadd132ps", "vfnmadd213ps", "vfnmadd231ps",
              "vfmadd132pd", "vfmadd213pd", "vfmadd231pd", "vfmsub132pd", "vfmsub213pd", "vfmsub231pd",
              "vfnmadd132pd", "vfnmadd213pd", "vfnmadd231pd",
              "vfmadd132ss", "vfmadd213ss", "vfmadd231ss", "vfmadd132sd", "vfmadd213sd", "vfmadd231sd",
              "vfmsub213ss", "vfmsub231ss", "vfmsub213sd", "vfmsub231sd",
              "vfnmadd213ss", "vfnmadd231ss", "vfnmadd213sd", "vfnmadd231sd") and len(ops) == 3:
        is_scalar = mn.endswith("ss") or mn.endswith("sd")
        is_d = mn.endswith("pd") or mn.endswith("sd")
        order = "132" if "132" in mn else ("213" if "213" in mn else "231")
        is_sub = "fmsub" in mn
        is_neg = "fnmadd" in mn
        if is_scalar:
            d = _xmm_idx(ops[0])
            s2 = _xmm_idx(ops[1])
            s3_e = _read_sse64(ops[2]) if is_d else _read_sse32(ops[2])
            if is_d:
                m_expr = {"132": "(_v1 * _v3)", "213": "(_v2 * _v1)", "231": "(_v2 * _v3)"}[order]
                a_var = {"132": "_v2", "213": "_v3", "231": "_v1"}[order]
                res_e = f"(-{m_expr} + {a_var})" if is_neg else (f"({m_expr} - {a_var})" if is_sub else f"({m_expr} + {a_var})")
                lines.append(
                    f"    {{ double _v1 = x64_u64_f64(janus_x64_xmm_lo[{d}]), _v2 = x64_u64_f64(janus_x64_xmm_lo[{s2}]), _v3 = x64_u64_f64({s3_e}); "
                    f"janus_x64_xmm_lo[{d}] = x64_f64_u64({res_e}); janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
                )
            else:
                m_expr = {"132": "(_v1 * _v3)", "213": "(_v2 * _v1)", "231": "(_v2 * _v3)"}[order]
                a_var = {"132": "_v2", "213": "_v3", "231": "_v1"}[order]
                res_e = f"(-{m_expr} + {a_var})" if is_neg else (f"({m_expr} - {a_var})" if is_sub else f"({m_expr} + {a_var})")
                lines.append(
                    f"    {{ float _v1 = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _v2 = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{s2}]), _v3 = x64_u32_f32({s3_e}); "
                    f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)x64_f32_u32({res_e}); "
                    f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
                )
        else:
            d, is_y = _vec_reg_info(ops[0])
            w1 = _read_vec_lanes(ops[0], is_y)
            w2 = _read_vec_lanes(ops[1], is_y)
            w3 = _read_vec_lanes(ops[2], is_y)
            m_expr = {"132": "(_v1 * _v3)", "213": "(_v2 * _v1)", "231": "(_v2 * _v3)"}[order]
            a_var = {"132": "_v2", "213": "_v3", "231": "_v1"}[order]
            res_e = f"(-{m_expr} + {a_var})" if is_neg else (f"({m_expr} - {a_var})" if is_sub else f"({m_expr} + {a_var})")
            if is_d:
                nlanes = 4 if is_y else 2
                lines.append(
                    f"    {{ uint64_t _w1[4]={{{','.join(w1)}}}, _w2[4]={{{','.join(w2)}}}, _w3[4]={{{','.join(w3)}}}; "
                    f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                    f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) {{ "
                    f"double _v1 = x64_u64_f64(_w1[_l]), _v2 = x64_u64_f64(_w2[_l]), _v3 = x64_u64_f64(_w3[_l]); "
                    f"x64_ymm_w64({d}u, _l, x64_f64_u64({res_e})); }} }}"
                )
            else:
                nlanes = 8 if is_y else 4
                lines.append(
                    f"    {{ uint64_t _w1[4]={{{','.join(w1)}}}, _w2[4]={{{','.join(w2)}}}, _w3[4]={{{','.join(w3)}}}; "
                    f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                    f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) {{ "
                    f"float _v1 = x64_u32_f32((uint32_t)(_w1[_l >> 1] >> ((_l & 1u) * 32u))); "
                    f"float _v2 = x64_u32_f32((uint32_t)(_w2[_l >> 1] >> ((_l & 1u) * 32u))); "
                    f"float _v3 = x64_u32_f32((uint32_t)(_w3[_l >> 1] >> ((_l & 1u) * 32u))); "
                    f"x64_ymm_w32({d}u, _l, x64_f32_u32({res_e})); }} }}"
                )
        return lines, False

    if mn in ("vpaddb", "vpsubb", "vpaddw", "vpsubw", "vpmullw", "vpaddd", "vpsubd", "vpmulld", "vpaddq", "vpsubq") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        if mn in ("vpaddb", "vpsubb"):
            nq = 4 if is_y else 2
            sym = "+" if mn == "vpaddb" else "-"
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _q = 0u; _q < {nq}u; ++_q) {{ uint64_t _r = 0ull; "
                f"for (unsigned _k = 0u; _k < 8u; ++_k) {{ uint8_t _a = (uint8_t)(_aw[_q] >> (_k * 8u)); uint8_t _b = (uint8_t)(_bw[_q] >> (_k * 8u)); "
                f"_r |= ((uint64_t)(uint8_t)(_a {sym} _b)) << (_k * 8u); }} x64_ymm_w64({d}u, _q, _r); }} }}"
            )
        elif mn in ("vpaddw", "vpsubw", "vpmullw"):
            nq = 4 if is_y else 2
            sym = {"vpaddw": "+", "vpsubw": "-", "vpmullw": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _q = 0u; _q < {nq}u; ++_q) {{ uint64_t _r = 0ull; "
                f"for (unsigned _k = 0u; _k < 4u; ++_k) {{ uint16_t _a = (uint16_t)(_aw[_q] >> (_k * 16u)); uint16_t _b = (uint16_t)(_bw[_q] >> (_k * 16u)); "
                f"_r |= ((uint64_t)(uint16_t)(_a {sym} _b)) << (_k * 16u); }} x64_ymm_w64({d}u, _q, _r); }} }}"
            )
        elif mn in ("vpaddq", "vpsubq"):
            nlanes = 4 if is_y else 2
            sym = "+" if mn == "vpaddq" else "-"
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) x64_ymm_w64({d}u, _l, _aw[_l] {sym} _bw[_l]); }}"
            )
        else:
            nlanes = 8 if is_y else 4
            sym = {"vpaddd": "+", "vpsubd": "-", "vpmulld": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _l = 0u; _l < {nlanes}u; ++_l) {{ "
                f"uint32_t _a = (uint32_t)(_aw[_l >> 1] >> ((_l & 1u) * 32u)); "
                f"uint32_t _b = (uint32_t)(_bw[_l >> 1] >> ((_l & 1u) * 32u)); "
                f"x64_ymm_w32({d}u, _l, (uint32_t)(_a {sym} _b)); }} }}"
            )
        return lines, False

    if mn in ("vextractf128", "vextracti128") and len(ops) == 3:
        s, _ = _vec_reg_info(ops[1])
        imm = ops[2].imm & 1
        lo_e = f"janus_x64_ymm_hi_lo[{s}]" if imm else f"janus_x64_xmm_lo[{s}]"
        hi_e = f"janus_x64_ymm_hi_hi[{s}]" if imm else f"janus_x64_xmm_hi[{s}]"
        if ops[0].type == X.X86_OP_REG:
            d = _xmm_idx(ops[0])
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        else:
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; janus_x64_mem_w64(c->bus, _ea, {lo_e}); janus_x64_mem_w64(c->bus, _ea + 8ull, {hi_e}); }}")
        return lines, False

    if mn in ("vinsertf128", "vinserti128") and len(ops) == 4:
        d, _ = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], True)
        b0, b1, _, _ = _read_vec_lanes(ops[2], False)
        imm = ops[3].imm & 1
        if imm == 0:
            lines.append(f"    {{ uint64_t _a2={a2},_a3={a3},_b0={b0},_b1={b1}; janus_x64_xmm_lo[{d}]=_b0; janus_x64_xmm_hi[{d}]=_b1; janus_x64_ymm_hi_lo[{d}]=_a2; janus_x64_ymm_hi_hi[{d}]=_a3; }}")
        else:
            lines.append(f"    {{ uint64_t _a0={a0},_a1={a1},_b0={b0},_b1={b1}; janus_x64_xmm_lo[{d}]=_a0; janus_x64_xmm_hi[{d}]=_a1; janus_x64_ymm_hi_lo[{d}]=_b0; janus_x64_ymm_hi_hi[{d}]=_b1; }}")
        return lines, False

    if mn in ("vpshufd", "vshufps") and len(ops) in (3, 4):
        d, is_y = _vec_reg_info(ops[0])
        if mn == "vpshufd" and len(ops) == 3:
            w0, w1, w2, w3 = _read_vec_lanes(ops[1], is_y)
            imm = ops[2].imm & 0xFF
            nl = 8 if is_y else 4
            lines.append(
                f"    {{ uint64_t _sw[4]={{{w0},{w1},{w2},{w3}}}; uint32_t _t[8]; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) _t[_l] = (uint32_t)(_sw[_l >> 1] >> ((_l & 1u) * 32u)); "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _g = 0u; _g < {nl // 4}u; ++_g) {{ "
                f"x64_ymm_w32({d}u, _g*4u+0u, _t[_g*4u + ({imm & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+1u, _t[_g*4u + ({(imm >> 2) & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+2u, _t[_g*4u + ({(imm >> 4) & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+3u, _t[_g*4u + ({(imm >> 6) & 3}u)]); }} }}"
            )
            return lines, False
        if mn == "vshufps" and len(ops) == 4:
            a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
            b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
            imm = ops[3].imm & 0xFF
            nl = 8 if is_y else 4
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; uint32_t _a[8], _b[8]; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ _a[_l]=(uint32_t)(_aw[_l>>1]>>((_l&1u)*32u)); _b[_l]=(uint32_t)(_bw[_l>>1]>>((_l&1u)*32u)); }} "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _g = 0u; _g < {nl // 4}u; ++_g) {{ "
                f"x64_ymm_w32({d}u, _g*4u+0u, _a[_g*4u + ({imm & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+1u, _a[_g*4u + ({(imm >> 2) & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+2u, _b[_g*4u + ({(imm >> 4) & 3}u)]); "
                f"x64_ymm_w32({d}u, _g*4u+3u, _b[_g*4u + ({(imm >> 6) & 3}u)]); }} }}"
            )
            return lines, False

    if mn in ("vucomiss", "vcomiss", "vucomisd", "vcomisd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if mn.endswith("sd"):
            lines.append(f"    x64_ucomi_flags(c, x64_u64_f64(janus_x64_xmm_lo[{d}]), x64_u64_f64({_read_sse64(ops[1])}));")
        else:
            lines.append(f"    x64_ucomi_flags(c, (double)x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), (double)x64_u32_f32({_read_sse32(ops[1])}));")
        return lines, False

    if mn in ("vcvtsi2ss", "vcvtsi2sd") and len(ops) == 3:
        d, s1 = _xmm_idx(ops[0]), _xmm_idx(ops[1])
        bits = _op_bits64(ops[2])
        src_e, _ = _op_read64(ins, ops[2], force_bits=bits)
        sval = f"(int64_t)({src_e})" if bits == 64 else f"(int32_t)(uint32_t)({src_e})"
        if mn == "vcvtsi2ss":
            lines.append(f"    {{ uint64_t _lo = (janus_x64_xmm_lo[{s1}] & 0xFFFFFFFF00000000ull) | (uint64_t)x64_f32_u32((float)({sval})), _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}]=_lo; janus_x64_xmm_hi[{d}]=_hi; janus_x64_ymm_hi_lo[{d}]=0ull; janus_x64_ymm_hi_hi[{d}]=0ull; }}")
        else:
            lines.append(f"    {{ uint64_t _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}]=x64_f64_u64((double)({sval})); janus_x64_xmm_hi[{d}]=_hi; janus_x64_ymm_hi_lo[{d}]=0ull; janus_x64_ymm_hi_hi[{d}]=0ull; }}")
        return lines, False

    if mn in ("vcvttss2si", "vcvtss2si", "vcvttsd2si", "vcvtsd2si") and len(ops) == 2:
        bits = _op_bits64(ops[0])
        is_d = mn in ("vcvttsd2si", "vcvtsd2si")
        src_f = f"x64_u64_f64({_read_sse64(ops[1])})" if is_d else f"(double)x64_u32_f32({_read_sse32(ops[1])})"
        conv = f"x64_cvt_int(c, ({src_f}), {bits}, {int('cvtt' in mn)})"
        lines.append("    " + _op_write64(ins, ops[0], conv, force_bits=bits))
        return lines, False

    if mn in ("vcvtss2sd", "vcvtsd2ss") and len(ops) == 3:
        d, s1 = _xmm_idx(ops[0]), _xmm_idx(ops[1])
        if mn == "vcvtss2sd":
            lines.append(f"    {{ uint64_t _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = x64_f64_u64((double)x64_u32_f32({_read_sse32(ops[2])})); janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        else:
            lines.append(f"    {{ uint64_t _lo = (janus_x64_xmm_lo[{s1}] & 0xFFFFFFFF00000000ull) | (uint64_t)x64_f32_u32((float)x64_u64_f64({_read_sse64(ops[2])})), _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        return lines, False

    if mn in ("vsqrtss", "vsqrtsd") and len(ops) == 3:
        d, s1 = _xmm_idx(ops[0]), _xmm_idx(ops[1])
        if mn == "vsqrtsd":
            lines.append(f"    {{ uint64_t _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = x64_f64_u64(x64_sqrt_f64(x64_u64_f64({_read_sse64(ops[2])}))); janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        else:
            lines.append(f"    {{ uint64_t _lo = (janus_x64_xmm_lo[{s1}] & 0xFFFFFFFF00000000ull) | (uint64_t)x64_f32_u32(x64_sqrt_f32(x64_u32_f32({_read_sse32(ops[2])}))), _hi = janus_x64_xmm_hi[{s1}]; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}")
        return lines, False

    if mn in ("paddd", "psubd", "pmulld", "paddq", "psubq", "paddw", "psubw", "paddb", "psubb") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("paddd", "psubd", "pmulld"):
            sym = {"paddd": "+", "psubd": "-", "pmulld": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _b = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)(x64_xmm_r32({d}u, _l) {sym} _b)); }} }}"
            )
        elif mn in ("paddq", "psubq"):
            sym = "+" if mn == "paddq" else "-"
            lines.append(f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; janus_x64_xmm_lo[{d}] = janus_x64_xmm_lo[{d}] {sym} _slo; janus_x64_xmm_hi[{d}] = janus_x64_xmm_hi[{d}] {sym} _shi; }}")
        elif mn in ("paddw", "psubw"):
            sym = "+" if mn == "paddw" else "-"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _k = 0u; _k < 4u; ++_k) {{ unsigned _sh = _k * 16u; "
                f"_rlo |= (uint64_t)(uint16_t)(((janus_x64_xmm_lo[{d}] >> _sh) & 0xFFFFu) {sym} ((_slo >> _sh) & 0xFFFFu)) << _sh; "
                f"_rhi |= (uint64_t)(uint16_t)(((janus_x64_xmm_hi[{d}] >> _sh) & 0xFFFFu) {sym} ((_shi >> _sh) & 0xFFFFu)) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            sym = "+" if mn == "paddb" else "-"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _k = 0u; _k < 8u; ++_k) {{ unsigned _sh = _k * 8u; "
                f"_rlo |= (uint64_t)(uint8_t)(((janus_x64_xmm_lo[{d}] >> _sh) & 0xFFu) {sym} ((_slo >> _sh) & 0xFFu)) << _sh; "
                f"_rhi |= (uint64_t)(uint8_t)(((janus_x64_xmm_hi[{d}] >> _sh) & 0xFFu) {sym} ((_shi >> _sh) & 0xFFu)) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("pslld", "psrld", "psrad", "psllq", "psrlq", "pslldq", "psrldq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        cnt_e = f"(unsigned)({ops[1].imm & 0xFF}u)" if ops[1].type == X.X86_OP_IMM else f"(unsigned)janus_x64_xmm_lo[{_xmm_idx(ops[1])}]"
        if mn in ("pslldq", "psrldq"):
            is_l = (mn == "pslldq")
            lines.append(
                f"    {{ unsigned _nb = {cnt_e}; if (_nb >= 16u) {{ janus_x64_xmm_lo[{d}]=0ull; janus_x64_xmm_hi[{d}]=0ull; }} "
                f"else if (_nb > 0u) {{ unsigned __int128 _v = ((unsigned __int128)janus_x64_xmm_hi[{d}] << 64) | janus_x64_xmm_lo[{d}]; "
                f"_v = {('_v << (_nb * 8u)' if is_l else '_v >> (_nb * 8u)')}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_v; janus_x64_xmm_hi[{d}] = (uint64_t)(_v >> 64); }} }}"
            )
        elif mn in ("psllq", "psrlq"):
            op_sh = "<<" if mn == "psllq" else ">>"
            lines.append(f"    {{ unsigned _c = {cnt_e}; if (_c >= 64u) {{ janus_x64_xmm_lo[{d}]=0ull; janus_x64_xmm_hi[{d}]=0ull; }} else {{ janus_x64_xmm_lo[{d}] {op_sh}= _c; janus_x64_xmm_hi[{d}] {op_sh}= _c; }} }}")
        else:
            if mn == "psrad":
                lines.append(f"    {{ unsigned _c = {cnt_e}; if (_c > 31u) _c = 31u; for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, (uint32_t)((int32_t)x64_xmm_r32({d}u, _l) >> _c)); }}")
            else:
                op_sh = "<<" if mn == "pslld" else ">>"
                lines.append(f"    {{ unsigned _c = {cnt_e}; for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, (_c >= 32u) ? 0u : (x64_xmm_r32({d}u, _l) {op_sh} _c)); }}")
        return lines, False

    if mn in ("punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "punpcklqdq":
            lines.append(f"    {{ uint64_t _slo = {lo_e}; janus_x64_xmm_hi[{d}] = _slo; }}")
        elif mn == "punpckhqdq":
            lines.append(f"    {{ uint64_t _shi = {hi_e}; janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{d}]; janus_x64_xmm_hi[{d}] = _shi; }}")
        elif mn == "punpckldq":
            lines.append(f"    {{ uint64_t _slo = {lo_e}; uint32_t _a0 = x64_xmm_r32({d}u, 0u), _a1 = x64_xmm_r32({d}u, 1u), _b0 = (uint32_t)_slo, _b1 = (uint32_t)(_slo >> 32); x64_xmm_w32({d}u,0u,_a0); x64_xmm_w32({d}u,1u,_b0); x64_xmm_w32({d}u,2u,_a1); x64_xmm_w32({d}u,3u,_b1); }}")
        else:
            lines.append(f"    {{ uint64_t _shi = {hi_e}; uint32_t _a2 = x64_xmm_r32({d}u, 2u), _a3 = x64_xmm_r32({d}u, 3u), _b2 = (uint32_t)_shi, _b3 = (uint32_t)(_shi >> 32); x64_xmm_w32({d}u,0u,_a2); x64_xmm_w32({d}u,1u,_b2); x64_xmm_w32({d}u,2u,_a3); x64_xmm_w32({d}u,3u,_b3); }}")
        return lines, False

    if mn in ("pinsrd", "pextrd", "pinsrq", "pextrq") and len(ops) == 3:
        imm = ops[2].imm
        if mn == "pinsrd":
            d = _xmm_idx(ops[0])
            val_e, _ = _op_read64(ins, ops[1], force_bits=32)
            lines.append(f"    x64_xmm_w32({d}u, {imm & 3}u, (uint32_t)({val_e}));")
        elif mn == "pextrd":
            s = _xmm_idx(ops[1])
            lines.append("    " + _op_write64(ins, ops[0], f"x64_xmm_r32({s}u, {imm & 3}u)", force_bits=32))
        elif mn == "pinsrq":
            d = _xmm_idx(ops[0])
            val_e, _ = _op_read64(ins, ops[1], force_bits=64)
            dst_arr = f"janus_x64_xmm_hi[{d}]" if (imm & 1) else f"janus_x64_xmm_lo[{d}]"
            lines.append(f"    {dst_arr} = (uint64_t)({val_e});")
        else:
            s = _xmm_idx(ops[1])
            src_arr = f"janus_x64_xmm_hi[{s}]" if (imm & 1) else f"janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], src_arr, force_bits=64))
        return lines, False

    if mn in ("vpinsrd", "vpinsrq") and len(ops) == 4:
        d, s1 = _xmm_idx(ops[0]), _xmm_idx(ops[1])
        imm = ops[3].imm
        is_q = (mn == "vpinsrq")
        val_e, _ = _op_read64(ins, ops[2], force_bits=64 if is_q else 32)
        if is_q:
            if imm & 1:
                lines.append(f"    {{ uint64_t _lo = janus_x64_xmm_lo[{s1}], _v = (uint64_t)({val_e}); janus_x64_xmm_lo[{d}]=_lo; janus_x64_xmm_hi[{d}]=_v; janus_x64_ymm_hi_lo[{d}]=0ull; janus_x64_ymm_hi_hi[{d}]=0ull; }}")
            else:
                lines.append(f"    {{ uint64_t _hi = janus_x64_xmm_hi[{s1}], _v = (uint64_t)({val_e}); janus_x64_xmm_lo[{d}]=_v; janus_x64_xmm_hi[{d}]=_hi; janus_x64_ymm_hi_lo[{d}]=0ull; janus_x64_ymm_hi_hi[{d}]=0ull; }}")
        else:
            lines.append(
                f"    {{ uint64_t _lo = janus_x64_xmm_lo[{s1}], _hi = janus_x64_xmm_hi[{s1}]; uint32_t _v = (uint32_t)({val_e}); "
                f"janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"x64_xmm_w32({d}u, {imm & 3}u, _v); }}"
            )
        return lines, False

    if mn in ("vpextrd", "vpextrq", "vextractps", "extractps") and len(ops) == 3:
        s = _xmm_idx(ops[1])
        imm = ops[2].imm
        if mn in ("vpextrd", "vextractps", "extractps"):
            lines.append("    " + _op_write64(ins, ops[0], f"x64_xmm_r32({s}u, {imm & 3}u)", force_bits=32))
        else:
            src_arr = f"janus_x64_xmm_hi[{s}]" if (imm & 1) else f"janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], src_arr, force_bits=64))
        return lines, False

    if mn in ("vpblendd", "vblendps") and len(ops) == 4:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        imm = ops[3].imm & 0xFF
        nl = 8 if is_y else 4
        lines.append(
            f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"uint32_t _av = (uint32_t)(_aw[_l >> 1] >> ((_l & 1u) * 32u)); "
            f"uint32_t _bv = (uint32_t)(_bw[_l >> 1] >> ((_l & 1u) * 32u)); "
            f"x64_ymm_w32({d}u, _l, (({imm}u >> _l) & 1u) ? _bv : _av); }} }}"
        )
        return lines, False

    if mn == "vcvtph2ps" and len(ops) == 2:
        d, is_y = _vec_reg_info(ops[0])
        nl = 8 if is_y else 4
        if ops[1].type == X.X86_OP_REG:
            s = _xmm_idx(ops[1])
            lo_e = f"janus_x64_xmm_lo[{s}]"
            hi_e = f"janus_x64_xmm_hi[{s}]" if is_y else "0ull"
        else:
            ea = _ea_expr64(ins, ops[1])
            lo_e = f"janus_x64_mem_r64(c->bus, {ea})"
            hi_e = f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)" if is_y else "0ull"
        lines.append(
            f"    {{ uint64_t _hlo = {lo_e}, _hhi = {hi_e}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"uint16_t _h = (uint16_t)(((_l < 4u) ? _hlo : _hhi) >> ((_l & 3u) * 16u)); "
            f"x64_ymm_w32({d}u, _l, x64_f16_to_f32_bits(_h)); }} }}"
        )
        return lines, False

    if mn == "vcvtps2ph" and len(ops) == 3:
        s, is_y = _vec_reg_info(ops[1])
        nl = 8 if is_y else 4
        if ops[0].type == X.X86_OP_REG:
            d = _xmm_idx(ops[0])
            lines.append(
                f"    {{ uint64_t _olo = 0ull, _ohi = 0ull; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
                f"uint64_t _h = (uint64_t)x64_f32_to_f16_bits(x64_ymm_r32({s}u, _l)); "
                f"if (_l < 4u) _olo |= (_h << (_l * 16u)); else _ohi |= (_h << ((_l - 4u) * 16u)); }} "
                f"janus_x64_xmm_lo[{d}] = _olo; janus_x64_xmm_hi[{d}] = _ohi; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
            )
        else:
            ea = _ea_expr64(ins, ops[0])
            hi_st = "janus_x64_mem_w64(c->bus, _ea + 8ull, _ohi);" if is_y else ""
            lines.append(
                f"    {{ uint64_t _ea = {ea}, _olo = 0ull, _ohi = 0ull; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
                f"uint64_t _h = (uint64_t)x64_f32_to_f16_bits(x64_ymm_r32({s}u, _l)); "
                f"if (_l < 4u) _olo |= (_h << (_l * 16u)); else _ohi |= (_h << ((_l - 4u) * 16u)); }} "
                f"janus_x64_mem_w64(c->bus, _ea, _olo); {hi_st} }}"
            )
        return lines, False

    if mn in ("vcvtdq2ps", "vcvttps2dq", "vcvtps2dq") and len(ops) == 2:
        d, is_y = _vec_reg_info(ops[0])
        w0, w1, w2, w3 = _read_vec_lanes(ops[1], is_y)
        nl = 8 if is_y else 4
        conv = "x64_f32_u32((float)(int32_t)_v)" if mn == "vcvtdq2ps" else "(uint32_t)(int32_t)x64_u32_f32(_v)"
        lines.append(
            f"    {{ uint64_t _sw[4]={{{w0},{w1},{w2},{w3}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"uint32_t _v = (uint32_t)(_sw[_l >> 1] >> ((_l & 1u) * 32u)); "
            f"x64_ymm_w32({d}u, _l, {conv}); }} }}"
        )
        return lines, False

    if mn in ("vpermq", "vpermpd") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        w0, w1, w2, w3 = _read_vec_lanes(ops[1], is_y)
        imm = ops[2].imm & 0xFF
        lines.append(
            f"    {{ uint64_t _sw[4] = {{{w0},{w1},{w2},{w3}}}; "
            f"janus_x64_xmm_lo[{d}] = _sw[{imm & 3}u]; janus_x64_xmm_hi[{d}] = _sw[{(imm >> 2) & 3}u]; "
            f"janus_x64_ymm_hi_lo[{d}] = _sw[{(imm >> 4) & 3}u]; janus_x64_ymm_hi_hi[{d}] = _sw[{(imm >> 6) & 3}u]; }}"
        )
        return lines, False

    if mn in ("pcmpeqd", "pcmpgtd", "pcmpeqb", "pcmpeqw", "pcmpeqq", "pcmpgtw", "pcmpgtq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("pcmpeqd", "pcmpgtd"):
            cmp_e = "(_a == _b)" if mn == "pcmpeqd" else "((int32_t)_a > (int32_t)_b)"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _a = x64_xmm_r32({d}u, _l); "
                f"uint32_t _b = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, ({cmp_e}) ? 0xFFFFFFFFu : 0u); }} }}"
            )
        elif mn == "pcmpeqq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] == _slo) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] == _shi) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif mn == "pcmpgtq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = ((int64_t)janus_x64_xmm_lo[{d}] > (int64_t)_slo) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"janus_x64_xmm_hi[{d}] = ((int64_t)janus_x64_xmm_hi[{d}] > (int64_t)_shi) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif mn in ("pcmpeqw", "pcmpgtw"):
            op_s = "==" if mn == "pcmpeqw" else ">"
            ct_s = "uint16_t" if mn == "pcmpeqw" else "int16_t"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _k = 0u; _k < 4u; ++_k) {{ unsigned _sh = _k * 16u; "
                f"if (({ct_s})((janus_x64_xmm_lo[{d}] >> _sh) & 0xFFFFu) {op_s} ({ct_s})((_slo >> _sh) & 0xFFFFu)) _rlo |= 0xFFFFull << _sh; "
                f"if (({ct_s})((janus_x64_xmm_hi[{d}] >> _sh) & 0xFFFFu) {op_s} ({ct_s})((_shi >> _sh) & 0xFFFFu)) _rhi |= 0xFFFFull << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _k = 0u; _k < 8u; ++_k) {{ unsigned _sh = _k * 8u; "
                f"if (((janus_x64_xmm_lo[{d}] >> _sh) & 0xFFu) == ((_slo >> _sh) & 0xFFu)) _rlo |= 0xFFull << _sh; "
                f"if (((janus_x64_xmm_hi[{d}] >> _sh) & 0xFFu) == ((_shi >> _sh) & 0xFFu)) _rhi |= 0xFFull << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("vpcmpeqd", "vpcmpgtd") and len(ops) == 3:
        d, is_y = _vec_reg_info(ops[0])
        a0, a1, a2, a3 = _read_vec_lanes(ops[1], is_y)
        b0, b1, b2, b3 = _read_vec_lanes(ops[2], is_y)
        nl = 8 if is_y else 4
        cmp_e = "(_a == _b)" if mn == "vpcmpeqd" else "((int32_t)_a > (int32_t)_b)"
        lines.append(
            f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"uint32_t _a = (uint32_t)(_aw[_l >> 1] >> ((_l & 1u) * 32u)); "
            f"uint32_t _b = (uint32_t)(_bw[_l >> 1] >> ((_l & 1u) * 32u)); "
            f"x64_ymm_w32({d}u, _l, ({cmp_e}) ? 0xFFFFFFFFu : 0u); }} }}"
        )
        return lines, False

    if mn in ("movddup", "movsldup", "movshdup") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if mn == "movddup":
            sb = _read_sse64(ops[1])
            lines.append(f"    {{ uint64_t _v = {sb}; janus_x64_xmm_lo[{d}] = _v; janus_x64_xmm_hi[{d}] = _v; }}")
        else:
            lo_e, hi_e = _read_xmm128(ops[1])
            sh = 32 if mn == "movshdup" else 0
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"uint32_t _u0 = (uint32_t)(_slo >> {sh}), _u2 = (uint32_t)(_shi >> {sh}); "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_u0 | ((uint64_t)_u0 << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_u2 | ((uint64_t)_u2 << 32); }}"
            )
        return lines, False

    if mn in ("popcnt", "tzcnt", "lzcnt") and len(ops) == 2:
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        mask = {16: "0xFFFFull", 32: "0xFFFFFFFFull", 64: "0xFFFFFFFFFFFFFFFFull"}[bits]
        if mn == "popcnt":
            lines.append(
                f"    {{ uint64_t _v = ({src_e}) & {mask}; uint64_t _n = 0ull; "
                f"for (uint64_t _t = _v; _t; _t &= (_t - 1ull)) _n++; "
                f"c->rflags &= ~(uint64_t)(X86_CF|X86_OF|X86_SF|X86_AF|X86_PF|X86_ZF); "
                f"if (_v == 0ull) c->rflags |= X86_ZF; {_op_write64(ins, ops[0], '_n', force_bits=bits)} }}"
            )
        elif mn == "tzcnt":
            lines.append(
                f"    {{ uint64_t _v = ({src_e}) & {mask}; uint64_t _n = 0ull; "
                f"if (_v == 0ull) {{ _n = {bits}ull; c->rflags |= X86_CF; c->rflags &= ~X86_ZF; }} "
                f"else {{ while ((_v & 1ull) == 0ull) {{ _v >>= 1; _n++; }} c->rflags &= ~X86_CF; if (_n == 0ull) c->rflags |= X86_ZF; else c->rflags &= ~X86_ZF; }} "
                f"{_op_write64(ins, ops[0], '_n', force_bits=bits)} }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _v = ({src_e}) & {mask}; uint64_t _n = 0ull; "
                f"if (_v == 0ull) {{ _n = {bits}ull; c->rflags |= X86_CF; c->rflags &= ~X86_ZF; }} "
                f"else {{ while ((_v & (1ull << ({bits}u - 1u))) == 0ull) {{ _v <<= 1; _n++; }} c->rflags &= ~X86_CF; if (_n == 0ull) c->rflags |= X86_ZF; else c->rflags &= ~X86_ZF; }} "
                f"{_op_write64(ins, ops[0], '_n', force_bits=bits)} }}"
            )
        return lines, False

    if mn in ("shlx", "shrx", "sarx") and len(ops) == 3:
        bits = _op_bits64(ops[0]) or 64
        mask = "0xFFFFFFFFull" if bits == 32 else "0xFFFFFFFFFFFFFFFFull"
        cmask = 31 if bits == 32 else 63
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        cnt_e, _ = _op_read64(ins, ops[2], force_bits=bits)
        if mn == "shlx":
            expr = f"((({src_e}) & {mask}) << (({cnt_e}) & {cmask}u)) & {mask}"
        elif mn == "shrx":
            expr = f"((({src_e}) & {mask}) >> (({cnt_e}) & {cmask}u))"
        else:
            st = "int32_t" if bits == 32 else "int64_t"
            expr = f"((uint64_t)(({st})(({src_e}) & {mask}) >> (({cnt_e}) & {cmask}u))) & {mask}"
        lines.append("    " + _op_write64(ins, ops[0], expr, force_bits=bits))
        return lines, False

    if mn == "bzhi" and len(ops) == 3:
        bits = _op_bits64(ops[0]) or 64
        mask = "0xFFFFFFFFull" if bits == 32 else "0xFFFFFFFFFFFFFFFFull"
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        cnt_e, _ = _op_read64(ins, ops[2], force_bits=bits)
        lines.append(
            f"    {{ uint64_t _s = ({src_e}) & {mask}; uint32_t _idx = (uint32_t)(({cnt_e}) & 0xFFull); "
            f"uint64_t _r = (_idx >= {bits}u) ? _s : (_s & ((1ull << _idx) - 1ull)); "
            f"c->rflags &= ~(uint64_t)(X86_CF | X86_ZF | X86_SF | X86_OF); "
            f"if (_idx >= {bits}u) c->rflags |= X86_CF; "
            f"if (_r == 0ull) c->rflags |= X86_ZF; "
            f"if ((_r >> ({bits}u - 1u)) & 1ull) c->rflags |= X86_SF; "
            f"{_op_write64(ins, ops[0], '_r', force_bits=bits)} }}"
        )
        return lines, False

    if mn == "rorx" and len(ops) == 3:
        bits = _op_bits64(ops[0]) or 64
        mask = "0xFFFFFFFFull" if bits == 32 else "0xFFFFFFFFFFFFFFFFull"
        cmask = 31 if bits == 32 else 63
        cval = ops[2].imm & cmask
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        if cval == 0:
            expr = f"(({src_e}) & {mask})"
        else:
            expr = f"((((({src_e}) & {mask}) >> {cval}u) | ((({src_e}) & {mask}) << ({bits}u - {cval}u))) & {mask})"
        lines.append("    " + _op_write64(ins, ops[0], expr, force_bits=bits))
        return lines, False

    if mn in ("punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        is_lo = mn in ("punpcklbw", "punpcklwd")
        src_part_d = f"janus_x64_xmm_lo[{d}]" if is_lo else f"janus_x64_xmm_hi[{d}]"
        src_part_s = lo_e if is_lo else hi_e
        if mn in ("punpcklbw", "punpckhbw"):
            lines.append(
                f"    {{ uint64_t _a = {src_part_d}, _b = {src_part_s}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ "
                f"_rlo |= (((_a >> (_k * 8)) & 0xFFull) << (_k * 16)) | (((_b >> (_k * 8)) & 0xFFull) << (_k * 16 + 8)); "
                f"_rhi |= (((_a >> ((_k + 4) * 8)) & 0xFFull) << (_k * 16)) | (((_b >> ((_k + 4) * 8)) & 0xFFull) << (_k * 16 + 8)); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _a = {src_part_d}, _b = {src_part_s}; "
                f"janus_x64_xmm_lo[{d}] = (_a & 0xFFFFull) | ((_b & 0xFFFFull) << 16) | (((_a >> 16) & 0xFFFFull) << 32) | (((_b >> 16) & 0xFFFFull) << 48); "
                f"janus_x64_xmm_hi[{d}] = ((_a >> 32) & 0xFFFFull) | (((_b >> 32) & 0xFFFFull) << 16) | (((_a >> 48) & 0xFFFFull) << 32) | (((_b >> 48) & 0xFFFFull) << 48); }}"
            )
        return lines, False

    if mn in ("psllw", "psrlw", "psraw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if ops[1].type == X.X86_OP_IMM:
            cnt_e = f"(uint64_t)({ops[1].imm & 0xFF}u)"
        else:
            cnt_e = _read_xmm128(ops[1])[0]
        if mn == "psraw":
            lines.append(
                f"    {{ uint64_t _c = {cnt_e}; unsigned _sh = (_c > 15ull) ? 15u : (unsigned)_c; "
                f"uint64_t _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ "
                f"int16_t _w0 = (int16_t)((janus_x64_xmm_lo[{d}] >> (_k * 16)) & 0xFFFFu); "
                f"int16_t _w1 = (int16_t)((janus_x64_xmm_hi[{d}] >> (_k * 16)) & 0xFFFFu); "
                f"_rlo |= ((uint64_t)(uint16_t)(_w0 >> _sh)) << (_k * 16); "
                f"_rhi |= ((uint64_t)(uint16_t)(_w1 >> _sh)) << (_k * 16); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            op_sh = "<<" if mn == "psllw" else ">>"
            lines.append(
                f"    {{ uint64_t _c = {cnt_e}; "
                f"if (_c >= 16ull) {{ janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull; }} else {{ "
                f"unsigned _sh = (unsigned)_c; uint64_t _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ "
                f"uint16_t _w0 = (uint16_t)((janus_x64_xmm_lo[{d}] >> (_k * 16)) & 0xFFFFu); "
                f"uint16_t _w1 = (uint16_t)((janus_x64_xmm_hi[{d}] >> (_k * 16)) & 0xFFFFu); "
                f"_rlo |= ((uint64_t)(uint16_t)(_w0 {op_sh} _sh)) << (_k * 16); "
                f"_rhi |= ((uint64_t)(uint16_t)(_w1 {op_sh} _sh)) << (_k * 16); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }} }}"
            )
        return lines, False

    if mn in ("packuswb", "packsswb") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        is_u = (mn == "packuswb")
        clamp_expr = "(_v < 0 ? 0u : (_v > 255 ? 255u : (uint8_t)_v))" if is_u else "(_v < -128 ? (uint8_t)(int8_t)-128 : (_v > 127 ? (uint8_t)127 : (uint8_t)(int8_t)_v))"
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 8; ++_k) {{ "
            f"int16_t _v = (int16_t)(((_k < 4 ? _dlo : _dhi) >> ((_k & 3) * 16)) & 0xFFFFu); "
            f"_rlo |= ((uint64_t){clamp_expr}) << (_k * 8); }} "
            f"for (int _k = 0; _k < 8; ++_k) {{ "
            f"int16_t _v = (int16_t)(((_k < 4 ? _slo : _shi) >> ((_k & 3) * 16)) & 0xFFFFu); "
            f"_rhi |= ((uint64_t){clamp_expr}) << (_k * 8); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("packusdw", "packssdw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        is_u = (mn == "packusdw")
        clamp_expr = "(_v < 0 ? 0u : (_v > 65535 ? 65535u : (uint16_t)_v))" if is_u else "(_v < -32768 ? (uint16_t)(int16_t)-32768 : (_v > 32767 ? (uint16_t)32767 : (uint16_t)(int16_t)_v))"
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 4; ++_k) {{ "
            f"int32_t _v = (int32_t)(((_k < 2 ? _dlo : _dhi) >> ((_k & 1) * 32)) & 0xFFFFFFFFu); "
            f"_rlo |= ((uint64_t){clamp_expr}) << (_k * 16); }} "
            f"for (int _k = 0; _k < 4; ++_k) {{ "
            f"int32_t _v = (int32_t)(((_k < 2 ? _slo : _shi) >> ((_k & 1) * 32)) & 0xFFFFFFFFu); "
            f"_rhi |= ((uint64_t){clamp_expr}) << (_k * 16); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("pmullw", "pmulhw", "pmulhuw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "pmullw":
            calc = "(uint16_t)((uint32_t)(uint16_t)_a * (uint32_t)(uint16_t)_b)"
        elif mn == "pmulhw":
            calc = "(uint16_t)(((int32_t)(int16_t)_a * (int32_t)(int16_t)_b) >> 16)"
        else:
            calc = "(uint16_t)(((uint32_t)(uint16_t)_a * (uint32_t)(uint16_t)_b) >> 16)"
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 4; ++_k) {{ "
            f"uint16_t _a = (uint16_t)((_dlo >> (_k * 16)) & 0xFFFFu), _b = (uint16_t)((_slo >> (_k * 16)) & 0xFFFFu); "
            f"_rlo |= ((uint64_t){calc}) << (_k * 16); "
            f"_a = (uint16_t)((_dhi >> (_k * 16)) & 0xFFFFu); _b = (uint16_t)((_shi >> (_k * 16)) & 0xFFFFu); "
            f"_rhi |= ((uint64_t){calc}) << (_k * 16); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("blendvps", "blendvpd", "pblendvb") and len(ops) in (2, 3):
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        m = _xmm_idx(ops[2]) if len(ops) == 3 else 0
        if mn == "blendvpd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"if (janus_x64_xmm_lo[{m}] >> 63) janus_x64_xmm_lo[{d}] = _slo; "
                f"if (janus_x64_xmm_hi[{m}] >> 63) janus_x64_xmm_hi[{d}] = _shi; }}"
            )
        elif mn == "blendvps":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"if (x64_xmm_r32({m}u, _l) & 0x80000000u) {{ "
                f"uint32_t _sv = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, _sv); }} }} }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, "
                f"_mlo = janus_x64_xmm_lo[{m}], _mhi = janus_x64_xmm_hi[{m}], _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 8; ++_k) {{ unsigned _sh = (unsigned)(_k * 8); "
                f"_rlo |= (((_mlo >> (_sh + 7u)) & 1ull) ? ((_slo >> _sh) & 0xFFull) : ((_dlo >> _sh) & 0xFFull)) << _sh; "
                f"_rhi |= (((_mhi >> (_sh + 7u)) & 1ull) ? ((_shi >> _sh) & 0xFFull) : ((_dhi >> _sh) & 0xFFull)) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("blendps", "blendpd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "blendpd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                + (f"janus_x64_xmm_lo[{d}] = _slo; " if (imm & 1) else "")
                + (f"janus_x64_xmm_hi[{d}] = _shi; " if (imm & 2) else "")
                + "}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"if ({imm}u & (1u << _l)) {{ "
                f"uint32_t _sv = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, _sv); }} }} }}"
            )
        return lines, False

    if mn in ("pextrb", "pextrw") and len(ops) == 3:
        s = _xmm_idx(ops[1])
        imm = ops[2].imm & (0xF if mn == "pextrb" else 0x7)
        if mn == "pextrb":
            w = f"janus_x64_xmm_lo[{s}]" if imm < 8 else f"janus_x64_xmm_hi[{s}]"
            sh = (imm & 7) * 8
            val_e = f"(({w} >> {sh}u) & 0xFFull)"
            dbits = _op_bits64(ops[0]) or 32
        else:
            w = f"janus_x64_xmm_lo[{s}]" if imm < 4 else f"janus_x64_xmm_hi[{s}]"
            sh = (imm & 3) * 16
            val_e = f"(({w} >> {sh}u) & 0xFFFFull)"
            dbits = _op_bits64(ops[0]) or 32
        lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=dbits))
        return lines, False

    if mn in ("pinsrb", "pinsrw") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        src_e, _ = _op_read64(ins, ops[1])
        imm = ops[2].imm & (0xF if mn == "pinsrb" else 0x7)
        if mn == "pinsrb":
            w = f"janus_x64_xmm_lo[{d}]" if imm < 8 else f"janus_x64_xmm_hi[{d}]"
            sh = (imm & 7) * 8
            lines.append(f"    {w} = ({w} & ~(0xFFull << {sh}u)) | ((({src_e}) & 0xFFull) << {sh}u);")
        else:
            w = f"janus_x64_xmm_lo[{d}]" if imm < 4 else f"janus_x64_xmm_hi[{d}]"
            sh = (imm & 3) * 16
            lines.append(f"    {w} = ({w} & ~(0xFFFFull << {sh}u)) | ((({src_e}) & 0xFFFFull) << {sh}u);")
        return lines, False

    if mn in (
        "cmpeqsd", "cmpltsd", "cmplesd", "cmpunordsd", "cmpneqsd", "cmpnltsd", "cmpnlesd", "cmpordsd",
        "cmpeqss", "cmpltss", "cmpless", "cmpunordss", "cmpneqss", "cmpnltss", "cmpnless", "cmpordss",
    ) and len(ops) == 2:
        d = _xmm_idx(ops[0])
        is_sd = mn.endswith("sd")
        pred = mn[3:-2]
        if is_sd:
            s_expr = f"janus_x64_xmm_lo[{_xmm_idx(ops[1])}]" if ops[1].type == X.X86_OP_REG else f"janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])})"
            cond_map = {
                "eq": "(_da == _db)", "lt": "(_da < _db)", "le": "(_da <= _db)",
                "unord": "((_da != _da) || (_db != _db))",
                "neq": "!(_da == _db)", "nlt": "!(_da < _db)", "nle": "!(_da <= _db)",
                "ord": "((_da == _da) && (_db == _db))",
            }
            lines.append(
                f"    {{ double _da = x64_u64_f64(janus_x64_xmm_lo[{d}]), _db = x64_u64_f64({s_expr}); "
                f"janus_x64_xmm_lo[{d}] = ({cond_map[pred]}) ? ~0ull : 0ull; }}"
            )
        else:
            s_expr = f"(uint32_t)janus_x64_xmm_lo[{_xmm_idx(ops[1])}]" if ops[1].type == X.X86_OP_REG else f"janus_x64_mem_r32(c->bus, {_ea_expr64(ins, ops[1])})"
            cond_map = {
                "eq": "(_fa == _fb)", "lt": "(_fa < _fb)", "le": "(_fa <= _fb)",
                "unord": "((_fa != _fa) || (_fb != _fb))",
                "neq": "!(_fa == _fb)", "nlt": "!(_fa < _fb)", "nle": "!(_fa <= _fb)",
                "ord": "((_fa == _fa) && (_fb == _fb))",
            }
            lines.append(
                f"    {{ float _fa = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _fb = x64_u32_f32({s_expr}); "
                f"x64_xmm_w32({d}u, 0u, ({cond_map[pred]}) ? 0xFFFFFFFFu : 0u); }}"
            )
        return lines, False

    if mn in (
        "cmpeqps", "cmpltps", "cmpleps", "cmpunordps", "cmpneqps", "cmpnltps", "cmpnleps", "cmpordps",
        "cmpeqpd", "cmpltpd", "cmplepd", "cmpunordpd", "cmpneqpd", "cmpnltpd", "cmpnlepd", "cmpordpd",
    ) and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        is_pd = mn.endswith("pd")
        pred = mn[3:-2]
        if is_pd:
            cond_map = {
                "eq": "(_da == _db)", "lt": "(_da < _db)", "le": "(_da <= _db)",
                "unord": "((_da != _da) || (_db != _db))",
                "neq": "!(_da == _db)", "nlt": "!(_da < _db)", "nle": "!(_da <= _db)",
                "ord": "((_da == _da) && (_db == _db))",
            }
            lines.append(
                f"    {{ double _da0 = x64_u64_f64(janus_x64_xmm_lo[{d}]), _db0 = x64_u64_f64({lo_e}); "
                f"double _da1 = x64_u64_f64(janus_x64_xmm_hi[{d}]), _db1 = x64_u64_f64({hi_e}); "
                f"double _da = _da0, _db = _db0; uint64_t _r0 = ({cond_map[pred]}) ? ~0ull : 0ull; "
                f"_da = _da1; _db = _db1; uint64_t _r1 = ({cond_map[pred]}) ? ~0ull : 0ull; "
                f"janus_x64_xmm_lo[{d}] = _r0; janus_x64_xmm_hi[{d}] = _r1; }}"
            )
        else:
            cond_map = {
                "eq": "(_fa == _fb)", "lt": "(_fa < _fb)", "le": "(_fa <= _fb)",
                "unord": "((_fa != _fa) || (_fb != _fb))",
                "neq": "!(_fa == _fb)", "nlt": "!(_fa < _fb)", "nle": "!(_fa <= _fb)",
                "ord": "((_fa == _fa) && (_fb == _fb))",
            }
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"float _fa = x64_u32_f32(x64_xmm_r32({d}u, _l)); "
                f"float _fb = x64_u32_f32((uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u))); "
                f"x64_xmm_w32({d}u, _l, ({cond_map[pred]}) ? 0xFFFFFFFFu : 0u); }} }}"
            )
        return lines, False

    if mn == "pcmpgtb" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 16; ++_k) {{ "
            f"int8_t _a = (int8_t)(((_k < 8 ? _dlo : _dhi) >> ((_k & 7) * 8)) & 0xFFu); "
            f"int8_t _b = (int8_t)(((_k < 8 ? _slo : _shi) >> ((_k & 7) * 8)) & 0xFFu); "
            f"uint64_t _m = (_a > _b) ? 0xFFull : 0ull; "
            f"if (_k < 8) _rlo |= _m << (_k * 8); else _rhi |= _m << ((_k - 8) * 8); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "pmaddubsw" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
            f"int32_t _u0 = (int32_t)((_dlo >> (_i * 16u)) & 0xFFu), _s0 = (int32_t)(int8_t)((_slo >> (_i * 16u)) & 0xFFu); "
            f"int32_t _u1 = (int32_t)((_dlo >> (_i * 16u + 8u)) & 0xFFu), _s1 = (int32_t)(int8_t)((_slo >> (_i * 16u + 8u)) & 0xFFu); "
            f"int32_t _p0 = _u0 * _s0 + _u1 * _s1; if (_p0 > 32767) _p0 = 32767; else if (_p0 < -32768) _p0 = -32768; "
            f"_rlo |= ((uint64_t)(uint16_t)_p0) << (_i * 16u); "
            f"int32_t _v0 = (int32_t)((_dhi >> (_i * 16u)) & 0xFFu), _t0 = (int32_t)(int8_t)((_shi >> (_i * 16u)) & 0xFFu); "
            f"int32_t _v1 = (int32_t)((_dhi >> (_i * 16u + 8u)) & 0xFFu), _t1 = (int32_t)(int8_t)((_shi >> (_i * 16u + 8u)) & 0xFFu); "
            f"int32_t _p1 = _v0 * _t0 + _v1 * _t1; if (_p1 > 32767) _p1 = 32767; else if (_p1 < -32768) _p1 = -32768; "
            f"_rhi |= ((uint64_t)(uint16_t)_p1) << (_i * 16u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "psadbw" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _sum0 = 0ull, _sum1 = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"int _a0 = (int)((_dlo >> (_i * 8u)) & 0xFFu), _b0 = (int)((_slo >> (_i * 8u)) & 0xFFu); "
            f"int _a1 = (int)((_dhi >> (_i * 8u)) & 0xFFu), _b1 = (int)((_shi >> (_i * 8u)) & 0xFFu); "
            f"_sum0 += (uint64_t)((_a0 >= _b0) ? (_a0 - _b0) : (_b0 - _a0)); "
            f"_sum1 += (uint64_t)((_a1 >= _b1) ? (_a1 - _b1) : (_b1 - _a1)); }} "
            f"janus_x64_xmm_lo[{d}] = _sum0 & 0xFFFFull; janus_x64_xmm_hi[{d}] = _sum1 & 0xFFFFull; }}"
        )
        return lines, False

    if mn == "pmaddwd" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint32_t _out[4]; "
            f"for (int _k = 0; _k < 4; ++_k) {{ "
            f"uint64_t _dw = (_k < 2) ? _dlo : _dhi, _sw = (_k < 2) ? _slo : _shi; "
            f"int _sh = (_k & 1) * 32; "
            f"int32_t _a0 = (int16_t)((_dw >> _sh) & 0xFFFFu), _a1 = (int16_t)((_dw >> (_sh + 16)) & 0xFFFFu); "
            f"int32_t _b0 = (int16_t)((_sw >> _sh) & 0xFFFFu), _b1 = (int16_t)((_sw >> (_sh + 16)) & 0xFFFFu); "
            f"_out[_k] = (uint32_t)(_a0 * _b0 + _a1 * _b1); }} "
            f"janus_x64_xmm_lo[{d}] = (uint64_t)_out[0] | ((uint64_t)_out[1] << 32); "
            f"janus_x64_xmm_hi[{d}] = (uint64_t)_out[2] | ((uint64_t)_out[3] << 32); }}"
        )
        return lines, False

    if mn == "pshufb" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _mlo = {lo_e}, _mhi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 16; ++_k) {{ "
            f"uint8_t _c = (uint8_t)(((_k < 8 ? _mlo : _mhi) >> ((_k & 7) * 8)) & 0xFFu); "
            f"uint8_t _v = (_c & 0x80u) ? 0u : (uint8_t)((((_c & 0xFu) < 8u ? _dlo : _dhi) >> ((_c & 7u) * 8u)) & 0xFFu); "
            f"if (_k < 8) _rlo |= ((uint64_t)_v) << (_k * 8); else _rhi |= ((uint64_t)_v) << ((_k - 8) * 8); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "pblendw" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < 4; ++_k) {{ unsigned _sh = (unsigned)(_k * 16); "
            f"_rlo |= (({imm}u & (1u << _k)) ? ((_slo >> _sh) & 0xFFFFull) : ((_dlo >> _sh) & 0xFFFFull)) << _sh; "
            f"_rhi |= (({imm}u & (1u << (_k + 4))) ? ((_shi >> _sh) & 0xFFFFull) : ((_dhi >> _sh) & 0xFFFFull)) << _sh; }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("pminsd", "pmaxsd", "pminud", "pmaxud", "pminsw", "pmaxsw", "pminuw", "pmaxuw", "pminub", "pmaxub", "pminsb", "pmaxsb") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        cmp_op = "<" if "min" in mn else ">"
        if mn.endswith("d"):
            ty = "int32_t" if "sd" in mn else "uint32_t"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"{ty} _a = ({ty})x64_xmm_r32({d}u, _l); "
                f"{ty} _b = ({ty})(uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)((_a {cmp_op} _b) ? _a : _b)); }} }}"
            )
        elif mn.endswith("w"):
            ty = "int16_t" if "sw" in mn else "uint16_t"
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ unsigned _sh = (unsigned)(_k * 16); "
                f"{ty} _a0 = ({ty})((_dlo >> _sh) & 0xFFFFu), _b0 = ({ty})((_slo >> _sh) & 0xFFFFu); "
                f"{ty} _a1 = ({ty})((_dhi >> _sh) & 0xFFFFu), _b1 = ({ty})((_shi >> _sh) & 0xFFFFu); "
                f"_rlo |= ((uint64_t)(uint16_t)((_a0 {cmp_op} _b0) ? _a0 : _b0)) << _sh; "
                f"_rhi |= ((uint64_t)(uint16_t)((_a1 {cmp_op} _b1) ? _a1 : _b1)) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            ty = "int8_t" if "sb" in mn else "uint8_t"
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 8; ++_k) {{ unsigned _sh = (unsigned)(_k * 8); "
                f"{ty} _a0 = ({ty})((_dlo >> _sh) & 0xFFu), _b0 = ({ty})((_slo >> _sh) & 0xFFu); "
                f"{ty} _a1 = ({ty})((_dhi >> _sh) & 0xFFu), _b1 = ({ty})((_shi >> _sh) & 0xFFu); "
                f"_rlo |= ((uint64_t)(uint8_t)((_a0 {cmp_op} _b0) ? _a0 : _b0)) << _sh; "
                f"_rhi |= ((uint64_t)(uint8_t)((_a1 {cmp_op} _b1) ? _a1 : _b1)) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in (
        "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
        "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq",
    ) and len(ops) == 2:
        d = _xmm_idx(ops[0])
        is_sx = mn.startswith("pmovsx")
        sf, df = mn[-2], mn[-1]
        sbits = {"b": 8, "w": 16, "d": 32}[sf]
        dbits = {"w": 16, "d": 32, "q": 64}[df]
        count = 128 // dbits
        nbytes = (count * sbits) // 8
        if ops[1].type == X.X86_OP_REG:
            s_expr = f"janus_x64_xmm_lo[{_xmm_idx(ops[1])}]"
        else:
            ea = _ea_expr64(ins, ops[1])
            if nbytes == 2:
                s_expr = f"(uint64_t)janus_x64_mem_r16(c->bus, {ea})"
            elif nbytes == 4:
                s_expr = f"(uint64_t)janus_x64_mem_r32(c->bus, {ea})"
            else:
                s_expr = f"janus_x64_mem_r64(c->bus, {ea})"
        st = f"{'int' if is_sx else 'uint'}{sbits}_t"
        dt = f"{'int' if is_sx else 'uint'}{dbits}_t"
        ut = f"uint{dbits}_t"
        smask = (1 << sbits) - 1
        dper64 = 64 // dbits
        lines.append(
            f"    {{ uint64_t _src = {s_expr}, _rlo = 0ull, _rhi = 0ull; "
            f"for (int _k = 0; _k < {count}; ++_k) {{ "
            f"{st} _sv = ({st})((_src >> (_k * {sbits})) & {smask}ull); "
            f"uint64_t _dv = (uint64_t)({ut})({dt})_sv; "
            f"if (_k < {dper64}) _rlo |= _dv << (_k * {dbits}); else _rhi |= _dv << ((_k - {dper64}) * {dbits}); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "ptest" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _alo = janus_x64_xmm_lo[{d}], _ahi = janus_x64_xmm_hi[{d}], _blo = {lo_e}, _bhi = {hi_e}; "
            f"c->rflags &= ~0x8D5ull; "
            f"if (((_alo & _blo) | (_ahi & _bhi)) == 0ull) c->rflags |= 0x40ull; "
            f"if ((((~_alo) & _blo) | ((~_ahi) & _bhi)) == 0ull) c->rflags |= 1ull; }}"
        )
        return lines, False

    if mn in ("movmskps", "movmskpd") and len(ops) == 2:
        bits = _op_bits64(ops[0]) or 32
        s = _xmm_idx(ops[1])
        if mn == "movmskpd":
            lines.append(
                f"    {{ uint64_t _m = ((janus_x64_xmm_lo[{s}] >> 63) & 1ull) | (((janus_x64_xmm_hi[{s}] >> 63) & 1ull) << 1); "
                f"{_op_write64(ins, ops[0], '_m', force_bits=bits)} }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _m = ((janus_x64_xmm_lo[{s}] >> 31) & 1ull) | (((janus_x64_xmm_lo[{s}] >> 63) & 1ull) << 1) "
                f"| (((janus_x64_xmm_hi[{s}] >> 31) & 1ull) << 2) | (((janus_x64_xmm_hi[{s}] >> 63) & 1ull) << 3); "
                f"{_op_write64(ins, ops[0], '_m', force_bits=bits)} }}"
            )
        return lines, False

    if mn == "pmovmskb" and len(ops) == 2:
        bits = _op_bits64(ops[0]) or 32
        s = _xmm_idx(ops[1])
        lines.append(
            f"    {{ uint64_t _lo = janus_x64_xmm_lo[{s}], _hi = janus_x64_xmm_hi[{s}], _m = 0ull; "
            f"for (int _k = 0; _k < 8; ++_k) {{ "
            f"if ((_lo >> (_k * 8 + 7)) & 1ull) _m |= (1ull << _k); "
            f"if ((_hi >> (_k * 8 + 7)) & 1ull) _m |= (1ull << (_k + 8)); }} "
            f"{_op_write64(ins, ops[0], '_m', force_bits=bits)} }}"
        )
        return lines, False

    if mn == "shufpd" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        p0 = f"janus_x64_xmm_hi[{d}]" if (imm & 1) else f"janus_x64_xmm_lo[{d}]"
        p1 = hi_e if (imm & 2) else lo_e
        lines.append(
            f"    {{ uint64_t _rlo = {p0}, _rhi = {p1}; janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("pshuflw", "pshufhw") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "pshuflw":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"uint64_t _w[4] = {{ _slo & 0xFFFFull, (_slo >> 16) & 0xFFFFull, (_slo >> 32) & 0xFFFFull, (_slo >> 48) & 0xFFFFull }}; "
                f"janus_x64_xmm_lo[{d}] = _w[{imm & 3}] | (_w[{(imm >> 2) & 3}] << 16) | (_w[{(imm >> 4) & 3}] << 32) | (_w[{(imm >> 6) & 3}] << 48); "
                f"janus_x64_xmm_hi[{d}] = _shi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"uint64_t _w[4] = {{ _shi & 0xFFFFull, (_shi >> 16) & 0xFFFFull, (_shi >> 32) & 0xFFFFull, (_shi >> 48) & 0xFFFFull }}; "
                f"janus_x64_xmm_lo[{d}] = _slo; "
                f"janus_x64_xmm_hi[{d}] = _w[{imm & 3}] | (_w[{(imm >> 2) & 3}] << 16) | (_w[{(imm >> 4) & 3}] << 32) | (_w[{(imm >> 6) & 3}] << 48); }}"
            )
        return lines, False

    if mn == "pmuludq" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFFull) * (_slo & 0xFFFFFFFFull); "
            f"janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] & 0xFFFFFFFFull) * (_shi & 0xFFFFFFFFull); }}"
        )
        return lines, False

    if mn == "pmuldq" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"janus_x64_xmm_lo[{d}] = (uint64_t)((int64_t)(int32_t)(uint32_t)janus_x64_xmm_lo[{d}] * (int64_t)(int32_t)(uint32_t)_slo); "
            f"janus_x64_xmm_hi[{d}] = (uint64_t)((int64_t)(int32_t)(uint32_t)janus_x64_xmm_hi[{d}] * (int64_t)(int32_t)(uint32_t)_shi); }}"
        )
        return lines, False

    if mn in ("pabsb", "pabsw", "pabsd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "pabsd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; uint32_t _o[4]; "
                f"for (int _k = 0; _k < 4; ++_k) {{ int32_t _v = (int32_t)(uint32_t)(((_k < 2) ? _slo : _shi) >> ((_k & 1) * 32)); "
                f"_o[_k] = (_v < 0) ? (uint32_t)(0u - (uint32_t)_v) : (uint32_t)_v; }} "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_o[0] | ((uint64_t)_o[1] << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_o[2] | ((uint64_t)_o[3] << 32); }}"
            )
        elif mn == "pabsw":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 4; ++_k) {{ unsigned _sh = (unsigned)(_k * 16); "
                f"int16_t _v0 = (int16_t)((_slo >> _sh) & 0xFFFFu), _v1 = (int16_t)((_shi >> _sh) & 0xFFFFu); "
                f"uint16_t _a0 = (_v0 < 0) ? (uint16_t)(0u - (uint16_t)_v0) : (uint16_t)_v0; "
                f"uint16_t _a1 = (_v1 < 0) ? (uint16_t)(0u - (uint16_t)_v1) : (uint16_t)_v1; "
                f"_rlo |= ((uint64_t)_a0) << _sh; _rhi |= ((uint64_t)_a1) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (int _k = 0; _k < 8; ++_k) {{ unsigned _sh = (unsigned)(_k * 8); "
                f"int8_t _v0 = (int8_t)((_slo >> _sh) & 0xFFu), _v1 = (int8_t)((_shi >> _sh) & 0xFFu); "
                f"uint8_t _a0 = (_v0 < 0) ? (uint8_t)(0u - (uint8_t)_v0) : (uint8_t)_v0; "
                f"uint8_t _a1 = (_v1 < 0) ? (uint8_t)(0u - (uint8_t)_v1) : (uint8_t)_v1; "
                f"_rlo |= ((uint64_t)_a0) << _sh; _rhi |= ((uint64_t)_a1) << _sh; }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("haddps", "hsubps", "haddpd", "hsubpd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        op_ch = "+" if "add" in mn else "-"
        if mn.endswith("pd"):
            lines.append(
                f"    {{ double _d0 = x64_u64_f64(janus_x64_xmm_lo[{d}]), _d1 = x64_u64_f64(janus_x64_xmm_hi[{d}]); "
                f"double _s0 = x64_u64_f64({lo_e}), _s1 = x64_u64_f64({hi_e}); "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64(_d0 {op_ch} _d1); "
                f"janus_x64_xmm_hi[{d}] = x64_f64_u64(_s0 {op_ch} _s1); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"float _r0 = x64_u32_f32((uint32_t)_dlo) {op_ch} x64_u32_f32((uint32_t)(_dlo >> 32)); "
                f"float _r1 = x64_u32_f32((uint32_t)_dhi) {op_ch} x64_u32_f32((uint32_t)(_dhi >> 32)); "
                f"float _r2 = x64_u32_f32((uint32_t)_slo) {op_ch} x64_u32_f32((uint32_t)(_slo >> 32)); "
                f"float _r3 = x64_u32_f32((uint32_t)_shi) {op_ch} x64_u32_f32((uint32_t)(_shi >> 32)); "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)x64_f32_u32(_r0) | ((uint64_t)x64_f32_u32(_r1) << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)x64_f32_u32(_r2) | ((uint64_t)x64_f32_u32(_r3) << 32); }}"
            )
        return lines, False

    if mn == "xgetbv":
        lines.append("    x64_w32(c, X64_RAX, 3u); x64_w32(c, X64_RDX, 0u);")
        return lines, False

    if mn == "pclmulqdq" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        a_sel = f"janus_x64_xmm_hi[{d}]" if (imm & 0x01) else f"janus_x64_xmm_lo[{d}]"
        b_sel = "_shi" if (imm & 0x10) else "_slo"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _a = {a_sel}, _b = {b_sel}, _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _k = 0u; _k < 64u; ++_k) {{ "
            f"if ((_a >> _k) & 1ull) {{ _rlo ^= (_b << _k); if (_k) _rhi ^= (_b >> (64u - _k)); }} }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "palignr" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint8_t _cat[32]; uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"_cat[_i] = (uint8_t)(_slo >> (_i * 8u)); _cat[_i + 8u] = (uint8_t)(_shi >> (_i * 8u)); "
            f"_cat[_i + 16u] = (uint8_t)(_dlo >> (_i * 8u)); _cat[_i + 24u] = (uint8_t)(_dhi >> (_i * 8u)); }} "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"unsigned _i0 = _i + {imm}u, _i1 = _i + 8u + {imm}u; "
            f"uint8_t _b0 = (_i0 < 32u) ? _cat[_i0] : 0u; uint8_t _b1 = (_i1 < 32u) ? _cat[_i1] : 0u; "
            f"_rlo |= ((uint64_t)_b0) << (_i * 8u); _rhi |= ((uint64_t)_b1) << (_i * 8u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("psubusb", "psubusw", "paddusb", "paddusw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        eb = 8 if mn.endswith("b") else 16
        em = 0xFF if eb == 8 else 0xFFFF
        n = 64 // eb
        is_sub = mn.startswith("psub")
        op_body = "(_a > _b) ? (_a - _b) : 0u" if is_sub else f"((_a + _b) > {em}u) ? {em}u : (_a + _b)"
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < {n}u; ++_i) {{ "
            f"uint32_t _a = (uint32_t)((_dlo >> (_i * {eb}u)) & 0x{em:x}u), _b = (uint32_t)((_slo >> (_i * {eb}u)) & 0x{em:x}u); "
            f"_rlo |= ((uint64_t)({op_body})) << (_i * {eb}u); "
            f"_a = (uint32_t)((_dhi >> (_i * {eb}u)) & 0x{em:x}u); _b = (uint32_t)((_shi >> (_i * {eb}u)) & 0x{em:x}u); "
            f"_rhi |= ((uint64_t)({op_body})) << (_i * {eb}u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("sha256rnds2", "sha256msg1", "sha256msg2") and len(ops) in (2, 3):
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sha256rnds2":
            wk_idx = _xmm_idx(ops[2]) if len(ops) == 3 else 0
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _wlo = janus_x64_xmm_lo[{wk_idx}]; "
                f"uint32_t _A = (uint32_t)(_shi >> 32), _B = (uint32_t)_shi, _E = (uint32_t)(_slo >> 32), _F = (uint32_t)_slo; "
                f"uint32_t _C = x64_xmm_r32({d}u, 3u), _D = x64_xmm_r32({d}u, 2u), _G = x64_xmm_r32({d}u, 1u), _H = x64_xmm_r32({d}u, 0u); "
                f"for (int _r = 0; _r < 2; ++_r) {{ uint32_t _wk = (uint32_t)(_wlo >> (_r * 32)); "
                f"uint32_t _ch = (_E & _F) ^ ((~_E) & _G), _maj = (_A & _B) ^ (_A & _C) ^ (_B & _C); "
                f"uint32_t _s0 = ((_A >> 2) | (_A << 30)) ^ ((_A >> 13) | (_A << 19)) ^ ((_A >> 22) | (_A << 10)); "
                f"uint32_t _s1 = ((_E >> 6) | (_E << 26)) ^ ((_E >> 11) | (_E << 21)) ^ ((_E >> 25) | (_E << 7)); "
                f"uint32_t _t1 = _H + _s1 + _ch + _wk, _t2 = _s0 + _maj; "
                f"_H = _G; _G = _F; _F = _E; _E = _D + _t1; _D = _C; _C = _B; _B = _A; _A = _t1 + _t2; }} "
                f"janus_x64_xmm_hi[{d}] = ((uint64_t)_A << 32) | (uint64_t)_B; "
                f"janus_x64_xmm_lo[{d}] = ((uint64_t)_E << 32) | (uint64_t)_F; }}"
            )
        elif mn == "sha256msg1":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; uint32_t _w[5] = {{ x64_xmm_r32({d}u, 0u), x64_xmm_r32({d}u, 1u), x64_xmm_r32({d}u, 2u), x64_xmm_r32({d}u, 3u), (uint32_t)_slo }}; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ uint32_t _x = _w[_i + 1u]; "
                f"uint32_t _s0 = ((_x >> 7) | (_x << 25)) ^ ((_x >> 18) | (_x << 14)) ^ (_x >> 3); "
                f"x64_xmm_w32({d}u, _i, _w[_i] + _s0); }} }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _shi = {hi_e}; uint32_t _w14 = (uint32_t)_shi, _w15 = (uint32_t)(_shi >> 32); "
                f"uint32_t _s0 = ((_w14 >> 17) | (_w14 << 15)) ^ ((_w14 >> 19) | (_w14 << 13)) ^ (_w14 >> 10); "
                f"uint32_t _w16 = x64_xmm_r32({d}u, 0u) + _s0; "
                f"uint32_t _s1 = ((_w15 >> 17) | (_w15 << 15)) ^ ((_w15 >> 19) | (_w15 << 13)) ^ (_w15 >> 10); "
                f"uint32_t _w17 = x64_xmm_r32({d}u, 1u) + _s1; "
                f"uint32_t _s2 = ((_w16 >> 17) | (_w16 << 15)) ^ ((_w16 >> 19) | (_w16 << 13)) ^ (_w16 >> 10); "
                f"uint32_t _w18 = x64_xmm_r32({d}u, 2u) + _s2; "
                f"uint32_t _s3 = ((_w17 >> 17) | (_w17 << 15)) ^ ((_w17 >> 19) | (_w17 << 13)) ^ (_w17 >> 10); "
                f"uint32_t _w19 = x64_xmm_r32({d}u, 3u) + _s3; "
                f"janus_x64_xmm_lo[{d}] = ((uint64_t)_w17 << 32) | (uint64_t)_w16; "
                f"janus_x64_xmm_hi[{d}] = ((uint64_t)_w19 << 32) | (uint64_t)_w18; }}"
            )
        return lines, False

    if mn in ("loop", "loope", "loopz", "loopne", "loopnz") and len(ops) == 1 and ops[0].type == X.X86_OP_IMM:
        tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
        fall = ins.address + ins.size
        if mn == "loop":
            cond = "(c->r[X64_RCX] != 0ull)"
        elif mn in ("loope", "loopz"):
            cond = "(c->r[X64_RCX] != 0ull && (c->rflags & X86_ZF))"
        else:
            cond = "(c->r[X64_RCX] != 0ull && !(c->rflags & X86_ZF))"
        lines.append("    c->r[X64_RCX] -= 1ull;")
        lines.append(f"    if ({cond}) {{ {_jump_to64(tgt, leaders, dispatch_fn)} }}")
        lines.append(f"    {_jump_to64(fall, leaders, dispatch_fn)}")
        return lines, True

    if mn == "cpuid":
        lines.append(
            "    { uint32_t _leaf = (uint32_t)c->r[X64_RAX], _sub = (uint32_t)c->r[X64_RCX]; "
            "if (_leaf == 0u) { c->r[X64_RAX] = 7ull; c->r[X64_RBX] = 0x756e6547ull; c->r[X64_RDX] = 0x49656e69ull; c->r[X64_RCX] = 0x6c65746eull; } "
            "else if (_leaf == 1u) { c->r[X64_RAX] = 0x000306C3ull; c->r[X64_RBX] = 0ull; c->r[X64_RCX] = 0x00982201ull; c->r[X64_RDX] = 0x07800000ull; } "
            "else if (_leaf == 7u && _sub == 0u) { c->r[X64_RAX] = 0ull; c->r[X64_RBX] = 0x00000108ull; c->r[X64_RCX] = 0ull; c->r[X64_RDX] = 0ull; } "
            "else { c->r[X64_RAX] = 0ull; c->r[X64_RBX] = 0ull; c->r[X64_RCX] = 0ull; c->r[X64_RDX] = 0ull; } }"
        )
        return lines, False

    if mn == "leave":
        lines.append("    c->r[X64_RSP] = c->r[X64_RBP]; c->r[X64_RBP] = x64_pop64(c);")
        return lines, False

    if mn == "ret":
        if ops:
            imm = ops[0].imm & 0xFFFF
            lines.append(f"    {{ uint64_t _ra = x64_pop64(c); c->r[X64_RSP] += 0x{imm:x}ull; c->rip = _ra; JANUS_MUSTTAIL return {dispatch_fn}(c); }}")
        else:
            lines.append(f"    c->rip = x64_pop64(c); JANUS_MUSTTAIL return {dispatch_fn}(c);")
        return lines, True

    raise UnsupportedInstructionError(
        f"Unsupported x86-64 instruction at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str} [{hex_bytes}]"
    )


def _wrap_locked_x64_stmts(ins: DecodedX64Insn, stmt_lines: List[str], term: bool) -> List[str]:
    """Serialize LOCK-prefixed memory RMW ops and memory XCHG when JANUS_X64_ATOMIC_LOCK is enabled."""
    if term or len(stmt_lines) <= 1:
        return stmt_lines
    pfx, mn = _strip_prefix_mn(ins.mnemonic)
    is_mem_xchg = (mn == "xchg" and any(op.type == X.X86_OP_MEM for op in ins.cs_insn.operands))
    if pfx == "lock" or is_mem_xchg:
        return [stmt_lines[0], "    JANUS_X64_LOCK_ACQUIRE();"] + stmt_lines[1:] + ["    JANUS_X64_LOCK_RELEASE();"]
    return stmt_lines


def lift_x64_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    extra_seeds: Optional[List[int]] = None,
    embed_image: bool = True,
    fallback_interp: bool = False,
) -> LiftResult:
    """Lift a PE32+/ELF64/Mach-O x86-64 binary into a standalone readable C translation unit."""
    if driver.arch != "x86_64":
        raise ValueError(f"lift_x64_driver requires x86_64 driver, got {driver.arch}")

    pfx = (prefix or driver.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    upfx = pfx.upper()
    dispatch_fn = f"{pfx}_dispatch"

    insns, leaders = discover_x64_blocks(driver, extra_seeds=extra_seeds)
    leader_set = set(leaders)

    blocks: Dict[int, List[DecodedX64Insn]] = {}
    for lva in leaders:
        blk: List[DecodedX64Insn] = []
        va = lva
        while va in insns:
            ins = insns[va]
            blk.append(ins)
            next_va = va + ins.size
            _pfx, base_mn = _strip_prefix_mn(ins.mnemonic)
            if base_mn in ("ret", "retf", "int3", "int", "ud2", "hlt", "jmp", "call", "loop", "loope", "loopz", "loopne", "loopnz", "jrcxz", "jecxz") or base_mn in JCC_MAP:
                break
            if next_va in leader_set:
                break
            va = next_va
        blocks[lva] = blk

    unsupported: List[str] = []
    out: List[str] = []
    out.append("/* Auto-generated by JANUS-AOT (clean-room Apache-2.0) */")
    out.append(f"/* Source: {driver.name} ({driver.fmt}/{driver.arch}, sha256={driver.sha256}) */")
    out.append(f"/* ImageBase=0x{driver.image_base:016x}, EntryVA=0x{driver.entry_va:016x}, Size=0x{len(driver.image):x} */")
    out.append("#define JANUS_NEED_X64_RUNTIME 1")
    out.append(RUNTIME_HEADER)
    out.append(_X64_SSE_HELPERS)
    if fallback_interp:
        out.append(_X64_FALLBACK_INTERP_C)
    out.append(f"#define {upfx}_IMAGE_BASE  0x{driver.image_base:016x}ull")
    out.append(f"#define {upfx}_IMAGE_SIZE  0x{len(driver.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA    0x{driver.entry_va:016x}ull")
    out.append(f"#define {upfx}_IMPORT_COUNT {len(driver.imports)}u")
    out.append("")

    # Import name table
    out.append(f"static const char *const {pfx}_import_names[{max(1, len(driver.imports))}] = {{")
    if driver.imports:
        for ie in driver.imports:
            out.append(f'    "{ie.dll}!{ie.name}",')
    else:
        out.append('    "",')
    out.append("};")
    out.append("")

    # Embedded original mapped image bytes (with synthetic 0xFFFF000000000000|idx IAT entries)
    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
        img = bytes(driver.image)
        for i in range(0, len(img), 16):
            chunk = img[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Forward declarations
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c);")
    for lva in leaders:
        out.append(f"static JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c);")
    out.append("")

    # Block bodies
    total_insns = 0
    for lva in leaders:
        blk = blocks[lva]
        total_insns += len(blk)
        out.append(f"static JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            try:
                stmt_lines, term = _emit_insn_x64(ins, driver, leader_set, dispatch_fn)
                out.extend(_wrap_locked_x64_stmts(ins, stmt_lines, term))
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(f"    c->rip = 0x{ins.address:x}ull; c->halted = 1; return;")
                terminated = True
                break
        if not terminated and blk:
            fall = blk[-1].address + blk[-1].size
            out.append(f"    {_jump_to64(fall, leader_set, dispatch_fn)}")
        out.append("}")
        out.append("")

    # Central fail-closed indirect/return/import dispatcher (or opt-in fallback interpreter)
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c) {{")
    out.append("    uint64_t tgt = c->rip;")
    out.append("    if (tgt == JANUS_X64_RET_SENTINEL) { return; }")
    out.append("    if ((tgt & JANUS_X64_IMPORT_MASK) == JANUS_X64_IMPORT_BASE) {")
    out.append("        uint32_t idx = (uint32_t)(tgt & 0xFFFFFFFFull);")
    out.append("        if (c->on_import) { c->on_import(c, idx); }")
    out.append("        if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_fn}(c);")
    out.append("    }")
    out.append("    switch (tgt) {")
    for lva in leaders:
        out.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname64(lva)}(c);")
    out.append("        default:")
    if fallback_interp:
        out.append("            janus_x64_fallback_interp(c);")
        out.append("            if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
        out.append(f"            JANUS_MUSTTAIL return {dispatch_fn}(c);")
    else:
        out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
        out.append("            c->halted = 1;")
        out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_x64_cpu_t *c, uint64_t fn_va) {{")
    out.append("    x64_push64(c, JANUS_X64_RET_SENTINEL);")
    out.append("    c->rip = fn_va;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(leaders),
        insn_count=total_insns,
        discovered_vas=leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )


def lift_x64_sharded(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    extra_seeds: Optional[List[int]] = None,
    blocks_per_shard: int = 48,
    fallback_interp: bool = False,
    harden: bool = False,
) -> Tuple[LiftResult, Dict[str, str]]:
    """Lift an x86-64 binary into sharded multi-file C translation units for parallel compilation.

    Returns (LiftResult, files_map) where files_map contains:
      - `{pfx}_common.h`: shared runtime, SSE/AVX2/x87/TLS externs, optional harden header, and block prototypes
      - `{pfx}_shard_0.c` .. `{pfx}_shard_{K-1}.c`: partitioned basic-block units
      - `{pfx}_dispatch.c`: central dispatcher, `{pfx}_call`, image bytes, and shared state defs
    """
    if driver.arch != "x86_64":
        raise ValueError(f"lift_x64_sharded requires x86_64 driver, got {driver.arch}")
    if harden and fallback_interp:
        raise ValueError("Cannot combine harden=True (strict static CFI allowlist) with fallback_interp=True (dynamic code execution)")
    blocks_per_shard = max(8, int(blocks_per_shard))

    pfx = (prefix or driver.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    upfx = pfx.upper()
    dispatch_fn = f"{pfx}_dispatch"

    insns, leaders = discover_x64_blocks(driver, extra_seeds=extra_seeds)
    leader_set = set(leaders)

    blocks: Dict[int, List[DecodedX64Insn]] = {}
    for lva in leaders:
        blk: List[DecodedX64Insn] = []
        va = lva
        while va in insns:
            ins = insns[va]
            blk.append(ins)
            next_va = va + ins.size
            _pfx, base_mn = _strip_prefix_mn(ins.mnemonic)
            if base_mn in ("ret", "retf", "int3", "int", "ud2", "hlt", "jmp", "call", "loop", "loope", "loopz", "loopne", "loopnz", "jrcxz", "jecxz") or base_mn in JCC_MAP:
                break
            if next_va in leader_set:
                break
            va = next_va
        blocks[lva] = blk

    # Shared header
    rt_hdr = RUNTIME_HEADER
    harden_pre_hdr: List[str] = []
    if harden:
        from .universal_hardening_and_raw_flash import _inject_mmio_bounds_checks
        rt_hdr = _inject_mmio_bounds_checks(RUNTIME_HEADER)
        harden_pre_hdr = [
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#define JANUS_HARDEN_OK 0",
            "#define JANUS_HARDEN_ERR_CANARY -11",
            "#define JANUS_HARDEN_ERR_CFI -13",
            "#define JANUS_HARDEN_ERR_MMIO -14",
            "#define JANUS_HARDEN_ERR_BUDGET -15",
            "#define JANUS_HARDEN_CANARY_VALUE 0x5A17C0DECAFEBABEull",
            "#define JANUS_HARDEN_CANARY_XOR_MASK 0xA5A55A5AF00DF00Dull",
            "typedef struct { uint64_t head_canary; uint64_t magic_xor; uint64_t tail_canary; } janus_harden_canary_frame_t;",
            "typedef struct {",
            "    janus_harden_canary_frame_t frame;",
            "    uint64_t mmio_min_addr;",
            "    uint64_t mmio_max_addr;",
            "    uint64_t max_blocks;",
            "    uint64_t blocks_executed;",
            "    uint64_t last_fault_addr;",
            "    int mmio_enabled;",
            "    int last_error;",
            "    uint32_t fault_count;",
            "} janus_harden_state_t;",
            "#ifndef JANUS_X64_TLS",
            "#ifdef JANUS_X64_THREAD_LOCAL",
            "#define JANUS_X64_TLS _Thread_local",
            "#else",
            "#define JANUS_X64_TLS",
            "#endif",
            "#endif",
            "#ifdef JANUS_X64_SHARDED_DEF",
            "JANUS_X64_TLS janus_harden_state_t g_janus_harden;",
            "#else",
            "extern JANUS_X64_TLS janus_harden_state_t g_janus_harden;",
            "#endif",
            "extern const uint64_t janus_harden_cfi_targets[];",
            "extern const size_t janus_harden_cfi_target_count;",
            "static inline void janus_harden_reset(void) {",
            "    g_janus_harden.frame.head_canary = JANUS_HARDEN_CANARY_VALUE;",
            "    g_janus_harden.frame.magic_xor = JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK;",
            "    g_janus_harden.frame.tail_canary = ~JANUS_HARDEN_CANARY_VALUE;",
            "    g_janus_harden.mmio_min_addr = 0ull;",
            "    g_janus_harden.mmio_max_addr = 0xFFFFFFFFFFFFFFFFull;",
            "    g_janus_harden.max_blocks = 50000000ull;",
            "    g_janus_harden.blocks_executed = 0ull;",
            "    g_janus_harden.last_fault_addr = 0ull;",
            "    g_janus_harden.mmio_enabled = 1;",
            "    g_janus_harden.last_error = 0;",
            "    g_janus_harden.fault_count = 0u;",
            "}",
            "static inline void janus_harden_set_mmio_window(uint64_t lo, uint64_t hi) { g_janus_harden.mmio_min_addr = lo; g_janus_harden.mmio_max_addr = hi; }",
            "static inline void janus_harden_set_max_blocks(uint64_t m) { g_janus_harden.max_blocks = m; }",
            "static inline int janus_harden_check_canary(const janus_harden_canary_frame_t *f) {",
            "    if (!f || f->head_canary != JANUS_HARDEN_CANARY_VALUE || f->magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) || f->tail_canary != (~JANUS_HARDEN_CANARY_VALUE)) {",
            "        g_janus_harden.last_error = JANUS_HARDEN_ERR_CANARY; g_janus_harden.fault_count++; return JANUS_HARDEN_ERR_CANARY;",
            "    }",
            "    return JANUS_HARDEN_OK;",
            "}",
            "static inline int janus_harden_check_mmio(uint64_t addr, uint32_t size, uint64_t min_addr, uint64_t max_addr) {",
            "    if (size == 0u || addr < min_addr || addr > max_addr || (uint64_t)(size - 1u) > (max_addr - addr)) {",
            "        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO; g_janus_harden.fault_count++; g_janus_harden.last_fault_addr = addr; return JANUS_HARDEN_ERR_MMIO;",
            "    }",
            "    return JANUS_HARDEN_OK;",
            "}",
            "static inline int janus_harden_step_block(void) {",
            "    if (++g_janus_harden.blocks_executed > g_janus_harden.max_blocks) {",
            "        g_janus_harden.last_error = JANUS_HARDEN_ERR_BUDGET; g_janus_harden.fault_count++; return JANUS_HARDEN_ERR_BUDGET;",
            "    }",
            "    return JANUS_HARDEN_OK;",
            "}",
            "static inline int janus_harden_cfi_valid(uint64_t tgt) {",
            "    size_t lo = 0u, hi = janus_harden_cfi_target_count;",
            "    while (lo < hi) {",
            "        size_t mid = lo + ((hi - lo) >> 1);",
            "        uint64_t v = janus_harden_cfi_targets[mid];",
            "        if (v == tgt) return 1;",
            "        if (v < tgt) lo = mid + 1u; else hi = mid;",
            "    }",
            "    return 0;",
            "}",
        ]

    hdr: List[str] = [
        "/* Auto-generated sharded header by JANUS-AOT (clean-room Apache-2.0) */",
        f"#ifndef {upfx}_COMMON_H",
        f"#define {upfx}_COMMON_H 1",
        "#define JANUS_NEED_X64_RUNTIME 1",
        *harden_pre_hdr,
        rt_hdr,
        "#ifndef JANUS_X64_SHARDED_DEF",
        "#define JANUS_X64_SHARDED_DECL 1",
        "#endif",
        _X64_SSE_HELPERS,
        f"#define {upfx}_IMAGE_BASE  0x{driver.image_base:016x}ull",
        f"#define {upfx}_IMAGE_SIZE  0x{len(driver.image):x}u",
        f"#define {upfx}_ENTRY_VA    0x{driver.entry_va:016x}ull",
        f"#define {upfx}_IMPORT_COUNT {len(driver.imports)}u",
        f"extern const char *const {pfx}_import_names[{max(1, len(driver.imports))}];",
        f"extern const uint8_t {pfx}_image_bytes[{len(driver.image)}];",
        f"JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c);",
        f"void {pfx}_call(janus_x64_cpu_t *c, uint64_t fn_va);",
    ]
    for lva in leaders:
        hdr.append(f"JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c);")
    hdr.append(f"#endif /* {upfx}_COMMON_H */")

    files: Dict[str, str] = {f"{pfx}_common.h": "\n".join(hdr) + "\n"}
    unsupported: List[str] = []
    total_insns = 0
    num_shards = max(1, (len(leaders) + blocks_per_shard - 1) // blocks_per_shard)
    for si in range(num_shards):
        chunk_vas = leaders[si * blocks_per_shard : (si + 1) * blocks_per_shard]
        sc: List[str] = [
            f"/* JANUS-AOT sharded unit {si}/{num_shards} ({len(chunk_vas)} blocks) */",
            f'#include "{pfx}_common.h"',
            "",
        ]
        for lva in chunk_vas:
            blk = blocks[lva]
            total_insns += len(blk)
            sc.append(f"JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c) {{")
            sc.append("    c->block_count++;")
            if harden:
                sc.append("    if (g_janus_harden.last_error != JANUS_HARDEN_OK || janus_harden_check_canary(&g_janus_harden.frame) != 0 || janus_harden_step_block() != 0) { c->halted = 1; return; }")
            terminated = False
            for ins in blk:
                try:
                    stmt_lines, term = _emit_insn_x64(ins, driver, leader_set, dispatch_fn)
                    sc.extend(_wrap_locked_x64_stmts(ins, stmt_lines, term))
                    if term:
                        terminated = True
                        break
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    sc.append(f"    /* UNSUPPORTED: {exc} */")
                    sc.append(f"    c->rip = 0x{ins.address:x}ull; c->halted = 1; return;")
                    terminated = True
                    break
            if not terminated and blk:
                fall = blk[-1].address + blk[-1].size
                sc.append(f"    {_jump_to64(fall, leader_set, dispatch_fn)}")
            sc.append("}")
            sc.append("")
        files[f"{pfx}_shard_{si}.c"] = "\n".join(sc)

    # Dispatch + state definition TU
    disp: List[str] = [
        "/* JANUS-AOT sharded dispatcher & state definitions */",
        "#define JANUS_X64_SHARDED_DEF 1",
        f'#include "{pfx}_common.h"',
    ]
    if fallback_interp:
        disp.append(_X64_FALLBACK_INTERP_C)
    if harden:
        sorted_vas = sorted(leaders)
        disp.append(f"const uint64_t janus_harden_cfi_targets[{max(1, len(sorted_vas))}] = {{")
        if sorted_vas:
            for va_i in sorted_vas:
                disp.append(f"    0x{va_i:016x}ull,")
        else:
            disp.append("    0ull,")
        disp.append("};")
        disp.append(f"const size_t janus_harden_cfi_target_count = {len(sorted_vas)}u;")
    disp.append(f"const char *const {pfx}_import_names[{max(1, len(driver.imports))}] = {{")
    if driver.imports:
        for ie in driver.imports:
            disp.append(f'    "{ie.dll}!{ie.name}",')
    else:
        disp.append('    "",')
    disp.append("};")
    disp.append(f"const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
    img = bytes(driver.image)
    for i in range(0, len(img), 16):
        chunk = img[i : i + 16]
        disp.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    disp.append("};")
    use_bsearch_dispatch = len(leaders) > 4096
    if use_bsearch_dispatch:
        disp.append("typedef void (*janus_x64_blk_fn_t)(janus_x64_cpu_t *);")
        disp.append(f"static const struct {{ uint64_t va; janus_x64_blk_fn_t fn; }} {pfx}_dispatch_tbl[{len(leaders)}] = {{")
        for lva in leaders:
            disp.append(f"    {{ 0x{lva:016x}ull, {_bname64(lva)} }},")
        disp.append("};")
    disp.append(f"JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c) {{")
    disp.append("    uint64_t tgt = c->rip;")
    disp.append("    if (tgt == JANUS_X64_RET_SENTINEL) { return; }")
    disp.append("    if ((tgt & JANUS_X64_IMPORT_MASK) == JANUS_X64_IMPORT_BASE) {")
    disp.append("        uint32_t idx = (uint32_t)(tgt & 0xFFFFFFFFull);")
    disp.append("        if (c->on_import) { c->on_import(c, idx); }")
    disp.append("        if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
    disp.append(f"        JANUS_MUSTTAIL return {dispatch_fn}(c);")
    disp.append("    }")
    if harden:
        disp.append("    if (!janus_harden_cfi_valid(tgt)) {")
        disp.append("        g_janus_harden.last_error = -13; g_janus_harden.fault_count++;")
        disp.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
        disp.append("        c->halted = 1; return;")
        disp.append("    }")
    if use_bsearch_dispatch:
        disp.append(f"    size_t _lo = 0u, _hi = {len(leaders)}u;")
        disp.append("    while (_lo < _hi) {")
        disp.append("        size_t _mid = _lo + ((_hi - _lo) >> 1);")
        disp.append(f"        uint64_t _v = {pfx}_dispatch_tbl[_mid].va;")
        disp.append(f"        if (_v == tgt) {{ JANUS_MUSTTAIL return {pfx}_dispatch_tbl[_mid].fn(c); }}")
        disp.append("        if (_v < tgt) _lo = _mid + 1u; else _hi = _mid;")
        disp.append("    }")
        if fallback_interp:
            disp.append("    janus_x64_fallback_interp(c);")
            disp.append("    if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
            disp.append(f"    JANUS_MUSTTAIL return {dispatch_fn}(c);")
        else:
            disp.append("    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
            disp.append("    c->halted = 1;")
            disp.append("    return;")
    else:
        disp.append("    switch (tgt) {")
        for lva in leaders:
            disp.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname64(lva)}(c);")
        disp.append("        default:")
        if fallback_interp:
            disp.append("            janus_x64_fallback_interp(c);")
            disp.append("            if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
            disp.append(f"            JANUS_MUSTTAIL return {dispatch_fn}(c);")
        else:
            disp.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
            disp.append("            c->halted = 1;")
            disp.append("            return;")
        disp.append("    }")
    disp.append("}")
    disp.append(f"void {pfx}_call(janus_x64_cpu_t *c, uint64_t fn_va) {{")
    if harden:
        disp.append("    if (janus_harden_check_canary(&g_janus_harden.frame) != 0) { c->halted = 1; return; }")
    disp.append("    x64_push64(c, JANUS_X64_RET_SENTINEL);")
    disp.append("    c->rip = fn_va;")
    disp.append("    c->halted = 0;")
    disp.append(f"    {dispatch_fn}(c);")
    disp.append("}")
    files[f"{pfx}_dispatch.c"] = "\n".join(disp) + "\n"

    summary_res = LiftResult(
        c_source=files[f"{pfx}_common.h"],
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(leaders),
        insn_count=total_insns,
        discovered_vas=leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    return summary_res, files
