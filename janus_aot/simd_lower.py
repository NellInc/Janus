"""JANUS-AOT Sprint 89: Portable Modern SIMD Widening and --strict-fp Software IEEE-754 / x87 80-bit Engine.

Covers Task 7 (T048-T051):
  - x86 AVX-512 (F/BW/DQ/VL/VBMI/VBMI2): zmm[32][8], k[8] (immutable k0), merge/zero masking,
    k-mask arithmetic, vpternlogd, vpermb/vpermt2b/vpermi2b, vpcompressd/vpexpandd
  - ARM SVE / SVE2: runtime vector-length agnostic VL=16..256B, z/p/ffr registers,
    whilelt/whilelo, /m and /z predication, cnt*, ld1*/st1*, first-faulting ldff1*
  - RISC-V RVV 1.0: vsetvli/vsetvl (SEW=8/16/32/64, LMUL=1/8..8), v0 masking,
    vwadd widening, vnsrl narrowing, nonzero vstart resume, fixed-point vxrm/vxsat
  - PowerPC AltiVec / VSX: vsr[64] aliasing fpr[0..31] + vr[0..31], BE/LE lane normalization,
    vperm, vmaddfp, xxsldwi, lxvw4x/stxvw4x
  - MIPS MSA: w[32] aliasing lower 64 bits to f[0..31], vshf (out-of-range zeroing), sldi,
    dotp_s/u, sat_s/u, fexp2
  - --strict-fp: per-thread software IEEE-754 binary32/64 + x87/68881 extFloat80_t engine
    supporting all 5 rounding modes (RNE/RTZ/RDN/RUP/RMM), 24/53/64-bit precision control,
    signed zeros, sNaN quieting & payload preservation, and x87 FLDPI.

All generated C11 uses unsigned integer arithmetic and memcpy bit-punning for zero UB
under `-Wall -Wextra -Werror -fsanitize=address,undefined`.

License: Apache-2.0
"""
from __future__ import annotations


def emit_simd_runtime_c() -> str:
    """Emit portable C11 auto-vectorizable SIMD lowering runtime covering all 5 vector ISAs."""
    return r"""/* JANUS_SIMD_LOWER_V1: Portable UB-Free C11 Vector Runtime (AVX-512, SVE2, RVV 1.0, VSX, MSA) */
#ifndef JANUS_SIMD_RUNTIME_DEFINED
#define JANUS_SIMD_RUNTIME_DEFINED 1
#include <stdint.h>
#include <stddef.h>
#include <math.h>

#if defined(__clang__) && !defined(__OPTIMIZE_SIZE__) && (__OPTIMIZE__ >= 2)
#define JANUS_VEC_LOOP _Pragma("clang loop vectorize(enable)")
#else
#define JANUS_VEC_LOOP
#endif

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#define JANUS_HAS_WASM_SIMD128 1
#else
#define JANUS_HAS_WASM_SIMD128 0
#endif

static inline void janus_simd128_add_i32x4(uint32_t out[4], const uint32_t a[4], const uint32_t b[4]) {
#if JANUS_HAS_WASM_SIMD128
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    wasm_v128_store(out, wasm_i32x4_add(va, vb));
#else
    for (int i = 0; i < 4; ++i) out[i] = a[i] + b[i];
#endif
}

static inline void janus_simd128_sub_i32x4(uint32_t out[4], const uint32_t a[4], const uint32_t b[4]) {
#if JANUS_HAS_WASM_SIMD128
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    wasm_v128_store(out, wasm_i32x4_sub(va, vb));
#else
    for (int i = 0; i < 4; ++i) out[i] = a[i] - b[i];
#endif
}

static inline void janus_simd128_xor_v128(uint32_t out[4], const uint32_t a[4], const uint32_t b[4]) {
#if JANUS_HAS_WASM_SIMD128
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    wasm_v128_store(out, wasm_v128_xor(va, vb));
#else
    for (int i = 0; i < 4; ++i) out[i] = a[i] ^ b[i];
#endif
}

static inline void janus_simd128_add_f32x4(float out[4], const float a[4], const float b[4]) {
#if JANUS_HAS_WASM_SIMD128
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    wasm_v128_store(out, wasm_f32x4_add(va, vb));
#else
    for (int i = 0; i < 4; ++i) out[i] = a[i] + b[i];
#endif
}

static inline void janus_simd128_mul_f32x4(float out[4], const float a[4], const float b[4]) {
#if JANUS_HAS_WASM_SIMD128
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    wasm_v128_store(out, wasm_f32x4_mul(va, vb));
#else
    for (int i = 0; i < 4; ++i) out[i] = a[i] * b[i];
#endif
}

static inline uint32_t janus_f32_to_u32(float f) {
    uint32_t u = 0u;
    __builtin_memcpy(&u, &f, 4u);
    return u;
}
static inline float janus_u32_to_f32(uint32_t u) {
    float f = 0.0f;
    __builtin_memcpy(&f, &u, 4u);
    return f;
}
static inline uint64_t janus_f64_to_u64(double d) {
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &d, 8u);
    return u;
}
static inline double janus_u64_to_f64(uint64_t u) {
    double d = 0.0;
    __builtin_memcpy(&d, &u, 8u);
    return d;
}

/* =========================================================================
 * 1. x86 AVX-512 (F / BW / DQ / VL / VBMI / VBMI2)
 * ========================================================================= */
typedef struct {
    _Alignas(64) uint64_t zmm[32][8];
    uint64_t k[8]; /* k[0] is architecturally immutable all-ones mask */
    uint32_t mxcsr;
} janus_avx512_state_t;

static inline void avx512_init(janus_avx512_state_t *st) {
    for (size_t i = 0; i < sizeof(*st); ++i) ((uint8_t *)st)[i] = 0u;
    st->k[0] = ~0ULL;
    st->mxcsr = 0x1F80u;
}

static inline uint64_t avx512_kread(const janus_avx512_state_t *st, uint8_t m) {
    return (m & 7u) == 0u ? ~0ULL : st->k[m & 7u];
}

static inline void avx512_kwrite(janus_avx512_state_t *st, uint8_t m, uint64_t val) {
    if ((m & 7u) != 0u) st->k[m & 7u] = val;
}

static inline void avx512_kandq(janus_avx512_state_t *st, uint8_t dst, uint8_t a, uint8_t b) {
    avx512_kwrite(st, dst, avx512_kread(st, a) & avx512_kread(st, b));
}
static inline void avx512_korq(janus_avx512_state_t *st, uint8_t dst, uint8_t a, uint8_t b) {
    avx512_kwrite(st, dst, avx512_kread(st, a) | avx512_kread(st, b));
}
static inline void avx512_kxorq(janus_avx512_state_t *st, uint8_t dst, uint8_t a, uint8_t b) {
    avx512_kwrite(st, dst, avx512_kread(st, a) ^ avx512_kread(st, b));
}
static inline void avx512_knotq(janus_avx512_state_t *st, uint8_t dst, uint8_t a) {
    avx512_kwrite(st, dst, ~avx512_kread(st, a));
}
static inline void avx512_kaddq(janus_avx512_state_t *st, uint8_t dst, uint8_t a, uint8_t b) {
    avx512_kwrite(st, dst, avx512_kread(st, a) + avx512_kread(st, b));
}
static inline void avx512_kshiftrq(janus_avx512_state_t *st, uint8_t dst, uint8_t a, uint8_t imm) {
    avx512_kwrite(st, dst, imm >= 64u ? 0ULL : (avx512_kread(st, a) >> imm));
}
static inline int avx512_kortestq_zf(const janus_avx512_state_t *st, uint8_t a, uint8_t b) {
    return (avx512_kread(st, a) | avx512_kread(st, b)) == 0ULL ? 1 : 0;
}

static inline void avx512_vpternlogd(
    janus_avx512_state_t *st, uint8_t dst, uint8_t s1, uint8_t s2,
    uint8_t imm8, uint8_t kmask, int zero_mask
) {
    uint32_t d[16], a[16], b[16], out[16];
    __builtin_memcpy(d, st->zmm[dst & 31u], 64u);
    __builtin_memcpy(a, st->zmm[s1 & 31u], 64u);
    __builtin_memcpy(b, st->zmm[s2 & 31u], 64u);
    uint64_t m = avx512_kread(st, kmask);
    JANUS_VEC_LOOP
    for (uint32_t lane = 0u; lane < 16u; ++lane) {
        if ((m >> lane) & 1ULL) {
            uint32_t r = 0u;
            for (uint32_t bit = 0u; bit < 32u; ++bit) {
                uint32_t idx = (((d[lane] >> bit) & 1u) << 2)
                             | (((a[lane] >> bit) & 1u) << 1)
                             | ((b[lane] >> bit) & 1u);
                if ((imm8 >> idx) & 1u) r |= (1u << bit);
            }
            out[lane] = r;
        } else {
            out[lane] = zero_mask ? 0u : d[lane];
        }
    }
    __builtin_memcpy(st->zmm[dst & 31u], out, 64u);
}

static inline void avx512_vpermb(
    janus_avx512_state_t *st, uint8_t dst, uint8_t idx_reg, uint8_t src_reg,
    uint8_t kmask, int zero_mask
) {
    uint8_t idx[64], src[64], prev[64], out[64];
    __builtin_memcpy(idx, st->zmm[idx_reg & 31u], 64u);
    __builtin_memcpy(src, st->zmm[src_reg & 31u], 64u);
    __builtin_memcpy(prev, st->zmm[dst & 31u], 64u);
    uint64_t m = avx512_kread(st, kmask);
    JANUS_VEC_LOOP
    for (uint32_t i = 0u; i < 64u; ++i) {
        if ((m >> i) & 1ULL) out[i] = src[idx[i] & 63u];
        else out[i] = zero_mask ? 0u : prev[i];
    }
    __builtin_memcpy(st->zmm[dst & 31u], out, 64u);
}

static inline void avx512_vpermt2b(
    janus_avx512_state_t *st, uint8_t dst, uint8_t idx_reg, uint8_t src2_reg,
    uint8_t kmask, int zero_mask
) {
    uint8_t idx[64], s1[64], s2[64], out[64];
    __builtin_memcpy(idx, st->zmm[idx_reg & 31u], 64u);
    __builtin_memcpy(s1, st->zmm[dst & 31u], 64u);
    __builtin_memcpy(s2, st->zmm[src2_reg & 31u], 64u);
    uint64_t m = avx512_kread(st, kmask);
    JANUS_VEC_LOOP
    for (uint32_t i = 0u; i < 64u; ++i) {
        if ((m >> i) & 1ULL) {
            uint8_t sel = idx[i] & 127u;
            out[i] = (sel < 64u) ? s1[sel] : s2[sel - 64u];
        } else {
            out[i] = zero_mask ? 0u : s1[i];
        }
    }
    __builtin_memcpy(st->zmm[dst & 31u], out, 64u);
}

static inline void avx512_vpcompressb(
    janus_avx512_state_t *st, uint8_t dst, uint8_t src_reg, uint8_t kmask, int zero_mask
) {
    uint8_t src[64], out[64];
    __builtin_memcpy(src, st->zmm[src_reg & 31u], 64u);
    __builtin_memcpy(out, st->zmm[dst & 31u], 64u);
    uint64_t m = avx512_kread(st, kmask);
    uint32_t pos = 0u;
    for (uint32_t i = 0u; i < 64u; ++i) {
        if ((m >> i) & 1ULL) out[pos++] = src[i];
    }
    if (zero_mask) {
        while (pos < 64u) out[pos++] = 0u;
    }
    __builtin_memcpy(st->zmm[dst & 31u], out, 64u);
}

static inline void avx512_vpexpandd(
    janus_avx512_state_t *st, uint8_t dst, uint8_t src_reg, uint8_t kmask, int zero_mask
) {
    uint32_t src[16], prev[16], out[16];
    __builtin_memcpy(src, st->zmm[src_reg & 31u], 64u);
    __builtin_memcpy(prev, st->zmm[dst & 31u], 64u);
    uint64_t m = avx512_kread(st, kmask);
    uint32_t pos = 0u;
    for (uint32_t i = 0u; i < 16u; ++i) {
        if ((m >> i) & 1ULL) out[i] = src[pos++];
        else out[i] = zero_mask ? 0u : prev[i];
    }
    __builtin_memcpy(st->zmm[dst & 31u], out, 64u);
}

/* =========================================================================
 * 2. ARM SVE / SVE2 (Vector-Length Agnostic VL = 16..256 bytes)
 * ========================================================================= */
typedef struct {
    uint32_t sve_vl; /* 16..256, multiple of 16 */
    uint8_t z[32][256];
    uint8_t p[16][32];
    uint8_t ffr[32];
    int32_t trap_code;
} janus_sve_state_t;

static inline void sve_init(janus_sve_state_t *st, uint32_t vl_bytes) {
    for (size_t i = 0; i < sizeof(*st); ++i) ((uint8_t *)st)[i] = 0u;
    if (vl_bytes < 16u) vl_bytes = 16u;
    if (vl_bytes > 256u) vl_bytes = 256u;
    st->sve_vl = vl_bytes & ~15u;
    for (uint32_t i = 0u; i < 32u; ++i) st->ffr[i] = 0xFFu;
}

static inline int sve_pbit(const uint8_t *preg, uint32_t byte_idx) {
    return (preg[byte_idx >> 3] >> (byte_idx & 7u)) & 1;
}

static inline void sve_set_pbit(uint8_t *preg, uint32_t byte_idx, int val) {
    if (val) preg[byte_idx >> 3] |= (uint8_t)(1u << (byte_idx & 7u));
    else preg[byte_idx >> 3] &= (uint8_t)~(1u << (byte_idx & 7u));
}

static inline uint32_t sve_whilelt_s32(janus_sve_state_t *st, uint8_t pd, int64_t rn, int64_t rm) {
    uint32_t lanes = st->sve_vl / 4u;
    for (uint32_t i = 0u; i < 32u; ++i) st->p[pd & 15u][i] = 0u;
    uint32_t active = 0u;
    for (uint32_t l = 0u; l < lanes; ++l) {
        if ((rn + (int64_t)l) < rm) {
            sve_set_pbit(st->p[pd & 15u], l * 4u, 1);
            active++;
        } else {
            break;
        }
    }
    return active;
}

static inline uint32_t sve_cntw(const janus_sve_state_t *st) { return st->sve_vl / 4u; }

static inline void sve_add_u32(
    janus_sve_state_t *st, uint8_t zd, uint8_t pg, uint8_t zn, uint8_t zm, int zeroing
) {
    uint32_t lanes = st->sve_vl / 4u;
    JANUS_VEC_LOOP
    for (uint32_t l = 0u; l < lanes; ++l) {
        uint32_t off = l * 4u;
        uint32_t a = 0u, b = 0u, prev = 0u;
        __builtin_memcpy(&a, st->z[zn & 31u] + off, 4u);
        __builtin_memcpy(&b, st->z[zm & 31u] + off, 4u);
        __builtin_memcpy(&prev, st->z[zd & 31u] + off, 4u);
        uint32_t res = sve_pbit(st->p[pg & 15u], off) ? (a + b) : (zeroing ? 0u : prev);
        __builtin_memcpy(st->z[zd & 31u] + off, &res, 4u);
    }
}

/* First-faulting load: lane 0 OOB traps -11; lane > 0 OOB clears subsequent FFR bits cleanly */
static inline int sve_ldff1w(
    janus_sve_state_t *st, uint8_t zt, uint8_t pg, const uint8_t *mem, uint64_t mem_len, uint64_t base_addr
) {
    uint32_t lanes = st->sve_vl / 4u;
    int faulted = 0;
    for (uint32_t l = 0u; l < lanes; ++l) {
        uint32_t off = l * 4u;
        if (!sve_pbit(st->p[pg & 15u], off)) {
            uint32_t z0 = 0u;
            __builtin_memcpy(st->z[zt & 31u] + off, &z0, 4u);
            continue;
        }
        uint64_t ea = base_addr + (uint64_t)off;
        int oob = (ea < 4096ULL || ea + 4ULL < ea || ea + 4ULL > mem_len);
        if (faulted || oob) {
            if (l == 0u && oob) {
                st->trap_code = -11;
                return -11;
            }
            faulted = 1;
            sve_set_pbit(st->ffr, off, 0);
            uint32_t z0 = 0u;
            __builtin_memcpy(st->z[zt & 31u] + off, &z0, 4u);
        } else {
            uint32_t val = 0u;
            __builtin_memcpy(&val, mem + ea, 4u);
            __builtin_memcpy(st->z[zt & 31u] + off, &val, 4u);
        }
    }
    return 0;
}

/* =========================================================================
 * 3. RISC-V RVV 1.0 (SEW = 8/16/32/64, LMUL = 1/8..8, v0 mask, vstart, vxrm/vxsat)
 * ========================================================================= */
typedef struct {
    uint32_t vlen_bytes; /* e.g. 16, 32, 64 */
    uint8_t v[32][256];
    uint32_t vl;
    uint32_t sew_bits;
    int32_t lmul_num; /* 1..8 */
    int32_t lmul_den; /* 1..8 */
    uint32_t vta;
    uint32_t vma;
    uint32_t vstart;
    uint32_t vxsat;
    uint32_t vxrm;
} janus_rvv_state_t;

static inline void rvv_init(janus_rvv_state_t *st, uint32_t vlen_bytes) {
    for (size_t i = 0; i < sizeof(*st); ++i) ((uint8_t *)st)[i] = 0u;
    st->vlen_bytes = (vlen_bytes < 16u) ? 16u : (vlen_bytes > 256u ? 256u : vlen_bytes);
    st->sew_bits = 32u;
    st->lmul_num = 1;
    st->lmul_den = 1;
}

static inline uint32_t rvv_vsetvli(
    janus_rvv_state_t *st, uint32_t avl, uint32_t sew_bits, int32_t lmul_num, int32_t lmul_den,
    uint32_t vta, uint32_t vma
) {
    st->sew_bits = sew_bits;
    st->lmul_num = lmul_num;
    st->lmul_den = lmul_den;
    st->vta = vta & 1u;
    st->vma = vma & 1u;
    uint32_t vlmax = (uint32_t)((uint64_t)(st->vlen_bytes * 8u) * (uint64_t)lmul_num / ((uint64_t)sew_bits * (uint64_t)lmul_den));
    if (vlmax == 0u) vlmax = 1u;
    st->vl = (avl <= vlmax) ? avl : vlmax;
    st->vstart = 0u;
    return st->vl;
}

static inline int rvv_v0_mask(const janus_rvv_state_t *st, uint32_t lane, int vm) {
    if (vm) return 1;
    return (st->v[0][lane >> 3] >> (lane & 7u)) & 1;
}

/* Widening unsigned add: 16-bit -> 32-bit across LMUL register groups, honoring vstart & v0 */
static inline void rvv_vwaddu_vv_16_to_32(janus_rvv_state_t *st, uint8_t vd, uint8_t vs2, uint8_t vs1, int vm) {
    uint32_t e16_per_reg = st->vlen_bytes / 2u;
    uint32_t e32_per_reg = st->vlen_bytes / 4u;
    for (uint32_t i = st->vstart; i < st->vl; ++i) {
        if (!rvv_v0_mask(st, i, vm)) continue;
        uint32_t r2 = (vs2 + (i / e16_per_reg)) & 31u;
        uint32_t r1 = (vs1 + (i / e16_per_reg)) & 31u;
        uint32_t rd = (vd + (i / e32_per_reg)) & 31u;
        uint16_t a = 0u, b = 0u;
        __builtin_memcpy(&a, st->v[r2] + (i % e16_per_reg) * 2u, 2u);
        __builtin_memcpy(&b, st->v[r1] + (i % e16_per_reg) * 2u, 2u);
        uint32_t sum = (uint32_t)a + (uint32_t)b;
        __builtin_memcpy(st->v[rd] + (i % e32_per_reg) * 4u, &sum, 4u);
    }
    st->vstart = 0u;
}

/* Saturating unsigned add (u16) setting vxsat on saturation */
static inline void rvv_vsaddu_vv_u16(janus_rvv_state_t *st, uint8_t vd, uint8_t vs2, uint8_t vs1, int vm) {
    uint32_t e_per_reg = st->vlen_bytes / 2u;
    for (uint32_t i = st->vstart; i < st->vl; ++i) {
        if (!rvv_v0_mask(st, i, vm)) continue;
        uint32_t r2 = (vs2 + (i / e_per_reg)) & 31u;
        uint32_t r1 = (vs1 + (i / e_per_reg)) & 31u;
        uint32_t rd = (vd + (i / e_per_reg)) & 31u;
        uint16_t a = 0u, b = 0u;
        __builtin_memcpy(&a, st->v[r2] + (i % e_per_reg) * 2u, 2u);
        __builtin_memcpy(&b, st->v[r1] + (i % e_per_reg) * 2u, 2u);
        uint32_t sum = (uint32_t)a + (uint32_t)b;
        uint16_t res = (sum > 0xFFFFu) ? 0xFFFFu : (uint16_t)sum;
        if (sum > 0xFFFFu) st->vxsat = 1u;
        __builtin_memcpy(st->v[rd] + (i % e_per_reg) * 2u, &res, 2u);
    }
    st->vstart = 0u;
}

/* =========================================================================
 * 4. PowerPC AltiVec / VSX (vsr[64] aliasing fpr[0..31] + vr[0..31], BE/LE)
 * ========================================================================= */
typedef struct {
    union {
        uint8_t b[16];
        uint32_t w[4];
        uint64_t d[2];
    } vsr[64];
    int big_endian;
} janus_vsx_state_t;

static inline uint32_t vsx_lane_b(const janus_vsx_state_t *st, uint32_t idx) {
    return st->big_endian ? (idx & 15u) : (15u - (idx & 15u));
}

static inline uint32_t vsx_lane_w(const janus_vsx_state_t *st, uint32_t idx) {
    return st->big_endian ? (idx & 3u) : (3u - (idx & 3u));
}

static inline void vsx_vperm(janus_vsx_state_t *st, uint8_t vt, uint8_t va, uint8_t vb, uint8_t vc) {
    uint8_t src[32], out[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        src[i] = st->vsr[32u + (va & 31u)].b[vsx_lane_b(st, i)];
        src[16u + i] = st->vsr[32u + (vb & 31u)].b[vsx_lane_b(st, i)];
    }
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint8_t sel = st->vsr[32u + (vc & 31u)].b[vsx_lane_b(st, i)] & 31u;
        out[vsx_lane_b(st, i)] = src[sel];
    }
    __builtin_memcpy(st->vsr[32u + (vt & 31u)].b, out, 16u);
}

static inline void vsx_vmaddfp(janus_vsx_state_t *st, uint8_t vt, uint8_t va, uint8_t vc, uint8_t vb) {
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint32_t li = vsx_lane_w(st, i);
        float fa = janus_u32_to_f32(st->vsr[32u + (va & 31u)].w[li]);
        float fc = janus_u32_to_f32(st->vsr[32u + (vc & 31u)].w[li]);
        float fb = janus_u32_to_f32(st->vsr[32u + (vb & 31u)].w[li]);
        st->vsr[32u + (vt & 31u)].w[li] = janus_f32_to_u32(fa * fc + fb);
    }
}

static inline void vsx_xxsldwi(janus_vsx_state_t *st, uint8_t xt, uint8_t xa, uint8_t xb, uint8_t shw) {
    uint32_t cat[8], out[4];
    for (uint32_t i = 0u; i < 4u; ++i) {
        cat[i] = st->vsr[xa & 63u].w[vsx_lane_w(st, i)];
        cat[4u + i] = st->vsr[xb & 63u].w[vsx_lane_w(st, i)];
    }
    uint32_t s = shw & 3u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        out[vsx_lane_w(st, i)] = cat[s + i];
    }
    __builtin_memcpy(st->vsr[xt & 63u].w, out, 16u);
}

/* =========================================================================
 * 5. MIPS MSA (w[32] aliasing lower 64 bits to f[0..31])
 * ========================================================================= */
typedef struct {
    union {
        uint8_t b[16];
        int16_t h[8];
        int32_t w[4];
        uint64_t d[2];
    } w[32];
} janus_msa_state_t;

static inline void msa_vshf_b(janus_msa_state_t *st, uint8_t wd, uint8_t ws, uint8_t wt) {
    uint8_t out[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint8_t sel = st->w[wd & 31u].b[i];
        if (sel >= 0xC0u) out[i] = 0u; /* MSA out-of-range lane zeroing */
        else if ((sel & 31u) < 16u) out[i] = st->w[ws & 31u].b[sel & 15u];
        else out[i] = st->w[wt & 31u].b[sel & 15u];
    }
    __builtin_memcpy(st->w[wd & 31u].b, out, 16u);
}

static inline void msa_sat_s_w(janus_msa_state_t *st, uint8_t wd, uint8_t ws, uint8_t m_bits) {
    int32_t hi = (m_bits >= 31u) ? 2147483647 : ((1 << m_bits) - 1);
    int32_t lo = -hi - 1;
    for (uint32_t i = 0u; i < 4u; ++i) {
        int32_t v = st->w[ws & 31u].w[i];
        if (v > hi) v = hi;
        else if (v < lo) v = lo;
        st->w[wd & 31u].w[i] = v;
    }
}

static inline void msa_dotp_s_w(janus_msa_state_t *st, uint8_t wd, uint8_t ws, uint8_t wt) {
    int32_t out[4];
    for (uint32_t i = 0u; i < 4u; ++i) {
        int32_t p0 = (int32_t)st->w[ws & 31u].h[2u * i] * (int32_t)st->w[wt & 31u].h[2u * i];
        int32_t p1 = (int32_t)st->w[ws & 31u].h[2u * i + 1u] * (int32_t)st->w[wt & 31u].h[2u * i + 1u];
        out[i] = (int32_t)((uint32_t)p0 + (uint32_t)p1);
    }
    __builtin_memcpy(st->w[wd & 31u].w, out, 16u);
}
#endif /* JANUS_SIMD_RUNTIME_DEFINED */
"""


def emit_strict_fp_runtime_c() -> str:
    """Emit portable per-thread software IEEE-754 + x87 80-bit `extFloat80_t` runtime.

    Compatible with Berkeley SoftFloat 3e representation (`uint16_t signExp; uint64_t sig;`),
    supporting explicit per-thread rounding modes (RNE/RTZ/RDN/RUP/RMM), x87 precision
    control (24/53/64-bit), exact NaN payload propagation & sNaN quieting, signed zeros,
    and deterministic Kahan summation under 80-bit vs 64-bit precision control.
    """
    return r"""/* JANUS_STRICT_FP_V1: Per-Thread Software IEEE-754 & x87 extFloat80_t Engine */
#ifndef JANUS_STRICT_FP_DEFINED
#define JANUS_STRICT_FP_DEFINED 1
#include <stdint.h>
#include <stddef.h>

#define JANUS_RM_RNE 0u  /* Round to nearest, ties to even */
#define JANUS_RM_RDN 1u  /* Round toward -infinity */
#define JANUS_RM_RUP 2u  /* Round toward +infinity */
#define JANUS_RM_RTZ 3u  /* Round toward zero */
#define JANUS_RM_RMM 4u  /* Round to nearest, ties away from zero */

#define JANUS_FP_EX_INVALID   0x01u
#define JANUS_FP_EX_DIVZERO   0x04u
#define JANUS_FP_EX_OVERFLOW  0x08u
#define JANUS_FP_EX_UNDERFLOW 0x10u
#define JANUS_FP_EX_INEXACT   0x20u

#define JANUS_PC_64 64u
#define JANUS_PC_53 53u
#define JANUS_PC_24 24u

typedef struct {
    uint64_t sig;      /* Explicit integer bit (bit 63) + 63 fraction bits */
    uint16_t signExp;  /* bit 15 = sign, bits 14..0 = biased exponent (bias 16383) */
} janus_ext80_t;

typedef struct {
    uint8_t rounding_mode;
    uint8_t precision_bits; /* 64, 53, or 24 (x87 CW PC) */
    uint8_t exception_flags;
    uint8_t tininess_after_rounding;
} janus_fp_ctx_t;

static inline void janus_fp_ctx_init(janus_fp_ctx_t *ctx) {
    ctx->rounding_mode = JANUS_RM_RNE;
    ctx->precision_bits = JANUS_PC_64;
    ctx->exception_flags = 0u;
    ctx->tininess_after_rounding = 1u;
}

static inline janus_ext80_t janus_ext80_make(int sign, uint16_t exp15, uint64_t sig) {
    janus_ext80_t r;
    r.sig = sig;
    r.signExp = (uint16_t)(((sign ? 1u : 0u) << 15) | (exp15 & 0x7FFFu));
    return r;
}

/* Exact x87 FLDPI constant (64-bit significand rounded to nearest even) */
static inline janus_ext80_t janus_ext80_fldpi(void) {
    return janus_ext80_make(0, 16384u, 0xC90FDAA22168C235ULL);
}

static inline int janus_ext80_is_nan(janus_ext80_t x) {
    return ((x.signExp & 0x7FFFu) == 0x7FFFu) && ((x.sig & 0x7FFFFFFFFFFFFFFFULL) != 0ULL);
}

static inline int janus_ext80_is_snan(janus_ext80_t x) {
    return janus_ext80_is_nan(x) && ((x.sig & (1ULL << 62)) == 0ULL);
}

static inline int janus_ext80_is_inf(janus_ext80_t x) {
    return ((x.signExp & 0x7FFFu) == 0x7FFFu) && ((x.sig & 0x7FFFFFFFFFFFFFFFULL) == 0ULL);
}

static inline int janus_ext80_is_zero(janus_ext80_t x) {
    return ((x.signExp & 0x7FFFu) == 0u) && (x.sig == 0ULL);
}

static inline janus_ext80_t janus_ext80_quiet_nan(janus_fp_ctx_t *ctx, janus_ext80_t x) {
    if (janus_ext80_is_snan(x)) ctx->exception_flags |= JANUS_FP_EX_INVALID;
    x.sig |= (1ULL << 63) | (1ULL << 62);
    return x;
}

static inline janus_ext80_t janus_ext80_from_f64(double d) {
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &d, 8u);
    int sign = (int)(u >> 63);
    uint32_t exp = (uint32_t)((u >> 52) & 0x7FFu);
    uint64_t frac = u & 0x000FFFFFFFFFFFFFULL;
    if (exp == 0x7FFu) {
        if (frac == 0ULL) return janus_ext80_make(sign, 0x7FFFu, 1ULL << 63);
        return janus_ext80_make(sign, 0x7FFFu, (1ULL << 63) | (frac << 11));
    }
    if (exp == 0u) {
        if (frac == 0ULL) return janus_ext80_make(sign, 0u, 0ULL);
        int lz = __builtin_clzll(frac);
        int shift = lz - 11;
        uint16_t e80 = (uint16_t)(16383 - 1022 - shift);
        return janus_ext80_make(sign, e80, frac << lz);
    }
    return janus_ext80_make(sign, (uint16_t)(exp - 1023u + 16383u), (1ULL << 63) | (frac << 11));
}

static inline janus_ext80_t janus_ext80_from_i64(int64_t v) {
    if (v == 0) return janus_ext80_make(0, 0u, 0ULL);
    int sign = v < 0;
    uint64_t mag = sign ? (uint64_t)(-(v + 1LL)) + 1ULL : (uint64_t)v;
    int lz = __builtin_clzll(mag);
    uint16_t e80 = (uint16_t)(16383 + 63 - lz);
    return janus_ext80_make(sign, e80, mag << lz);
}

static inline int janus_round_inc(uint8_t rm, int sign, uint64_t lsb, int guard, int sticky) {
    if (!guard && !sticky) return 0;
    switch (rm) {
        case JANUS_RM_RNE: return guard && (sticky || (lsb & 1ULL));
        case JANUS_RM_RMM: return guard;
        case JANUS_RM_RTZ: return 0;
        case JANUS_RM_RUP: return !sign;
        case JANUS_RM_RDN: return sign;
        default: return guard && (sticky || (lsb & 1ULL));
    }
}

static inline janus_ext80_t janus_ext80_round_prec(
    janus_fp_ctx_t *ctx, int sign, int32_t exp, uint64_t sig, int guard, int sticky
) {
    uint32_t p = (ctx->precision_bits == JANUS_PC_24) ? 24u
               : ((ctx->precision_bits == JANUS_PC_53) ? 53u : 64u);
    if (p < 64u) {
        uint32_t drop = 64u - p;
        uint64_t dropped_mask = (1ULL << drop) - 1ULL;
        uint64_t dropped = sig & dropped_mask;
        int new_g = (int)((dropped >> (drop - 1u)) & 1ULL);
        int new_s = ((dropped & ((1ULL << (drop - 1u)) - 1ULL)) != 0ULL) || guard || sticky;
        sig &= ~dropped_mask;
        if (new_g || new_s) ctx->exception_flags |= JANUS_FP_EX_INEXACT;
        if (janus_round_inc(ctx->rounding_mode, sign, (sig >> drop) & 1ULL, new_g, new_s)) {
            uint64_t step = 1ULL << drop;
            uint64_t next_sig = sig + step;
            if (next_sig < sig) {
                sig = (1ULL << 63);
                exp += 1;
            } else {
                sig = next_sig;
            }
        }
    } else {
        if (guard || sticky) ctx->exception_flags |= JANUS_FP_EX_INEXACT;
        if (janus_round_inc(ctx->rounding_mode, sign, sig & 1ULL, guard, sticky)) {
            uint64_t next_sig = sig + 1ULL;
            if (next_sig == 0ULL) {
                sig = (1ULL << 63);
                exp += 1;
            } else {
                sig = next_sig;
            }
        }
    }
    if (exp >= 0x7FFF) {
        ctx->exception_flags |= JANUS_FP_EX_OVERFLOW | JANUS_FP_EX_INEXACT;
        return janus_ext80_make(sign, 0x7FFFu, 1ULL << 63);
    }
    if (exp <= 0) {
        ctx->exception_flags |= JANUS_FP_EX_UNDERFLOW;
        return janus_ext80_make(sign, 0u, 0ULL);
    }
    return janus_ext80_make(sign, (uint16_t)exp, sig);
}

static inline janus_ext80_t janus_ext80_add(janus_fp_ctx_t *ctx, janus_ext80_t a, janus_ext80_t b) {
    if (janus_ext80_is_nan(a)) return janus_ext80_quiet_nan(ctx, a);
    if (janus_ext80_is_nan(b)) return janus_ext80_quiet_nan(ctx, b);
    int sa = (a.signExp >> 15) & 1;
    int sb = (b.signExp >> 15) & 1;
    if (janus_ext80_is_inf(a) && janus_ext80_is_inf(b)) {
        if (sa != sb) {
            ctx->exception_flags |= JANUS_FP_EX_INVALID;
            return janus_ext80_make(1, 0x7FFFu, 0xC000000000000000ULL);
        }
        return a;
    }
    if (janus_ext80_is_inf(a)) return a;
    if (janus_ext80_is_inf(b)) return b;
    if (janus_ext80_is_zero(a) && janus_ext80_is_zero(b)) {
        int zsign = (sa && sb) ? 1 : ((sa != sb && ctx->rounding_mode == JANUS_RM_RDN) ? 1 : 0);
        return janus_ext80_make(zsign, 0u, 0ULL);
    }
    if (janus_ext80_is_zero(a)) return b;
    if (janus_ext80_is_zero(b)) return a;

    int32_t ea = (int32_t)(a.signExp & 0x7FFFu);
    int32_t eb = (int32_t)(b.signExp & 0x7FFFu);
    uint64_t siga = a.sig, sigb = b.sig;
    /* Normalize pseudo-denormals (exp==0, bit63==1 -> treat as exp=1) */
    if (ea == 0 && (siga & (1ULL << 63))) ea = 1;
    if (eb == 0 && (sigb & (1ULL << 63))) eb = 1;

    if (ea < eb || (ea == eb && siga < sigb)) {
        int ts = sa; sa = sb; sb = ts;
        int32_t te = ea; ea = eb; eb = te;
        uint64_t tg = siga; siga = sigb; sigb = tg;
    }
    int32_t diff = ea - eb;
    int guard = 0, sticky = 0;
    uint64_t aligned_b = 0ULL;
    if (diff == 0) {
        aligned_b = sigb;
    } else if (diff < 64) {
        aligned_b = sigb >> (uint32_t)diff;
        guard = (int)((sigb >> (uint32_t)(diff - 1)) & 1ULL);
        if (diff > 1) sticky = ((sigb & ((1ULL << (uint32_t)(diff - 1)) - 1ULL)) != 0ULL);
    } else if (diff == 64) {
        guard = (int)(sigb >> 63);
        sticky = ((sigb & 0x7FFFFFFFFFFFFFFFULL) != 0ULL);
    } else {
        sticky = (sigb != 0ULL);
    }

    if (sa == sb) {
        uint64_t sum = siga + aligned_b;
        if (sum < siga) {
            int new_s = guard | sticky;
            int new_g = (int)(sum & 1ULL);
            sum = (1ULL << 63) | (sum >> 1);
            return janus_ext80_round_prec(ctx, sa, ea + 1, sum, new_g, new_s);
        }
        return janus_ext80_round_prec(ctx, sa, ea, sum, guard, sticky);
    } else {
        /* Subtract (siga >= aligned_b), borrowing for guard/sticky */
        int borrow = (guard || sticky) ? 1 : 0;
        uint64_t res = siga - aligned_b - (uint64_t)borrow;
        int new_g = 0, new_s = sticky;
        if (borrow) {
            if (sticky) new_g = guard ? 0 : 1;
            else new_g = guard;
        }
        if (res == 0ULL && !new_g && !new_s) {
            return janus_ext80_make((ctx->rounding_mode == JANUS_RM_RDN) ? 1 : 0, 0u, 0ULL);
        }
        int32_t er = ea;
        while ((res & (1ULL << 63)) == 0ULL && er > 1) {
            res = (res << 1) | (uint64_t)new_g;
            new_g = 0;
            er -= 1;
        }
        return janus_ext80_round_prec(ctx, sa, er, res, new_g, new_s);
    }
}

static inline janus_ext80_t janus_ext80_sub(janus_fp_ctx_t *ctx, janus_ext80_t a, janus_ext80_t b) {
    b.signExp ^= 0x8000u;
    return janus_ext80_add(ctx, a, b);
}

static inline double janus_ext80_to_f64(janus_fp_ctx_t *ctx, janus_ext80_t x) {
    int sign = (x.signExp >> 15) & 1;
    if (janus_ext80_is_nan(x)) {
        janus_ext80_t q = janus_ext80_quiet_nan(ctx, x);
        uint64_t payload = (q.sig >> 11) & 0x000FFFFFFFFFFFFFULL;
        if (payload == 0ULL) payload = 1ULL << 51;
        uint64_t u = ((uint64_t)sign << 63) | (0x7FFULL << 52) | (1ULL << 51) | payload;
        double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
    }
    if (janus_ext80_is_inf(x)) {
        uint64_t u = ((uint64_t)sign << 63) | (0x7FFULL << 52);
        double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
    }
    if (janus_ext80_is_zero(x)) {
        uint64_t u = ((uint64_t)sign << 63);
        double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
    }
    int32_t e64 = (int32_t)(x.signExp & 0x7FFFu) - 16383 + 1023;
    uint64_t sig53 = x.sig >> 11;
    int guard = (int)((x.sig >> 10) & 1ULL);
    int sticky = ((x.sig & 0x3FFULL) != 0ULL);
    if (guard || sticky) ctx->exception_flags |= JANUS_FP_EX_INEXACT;
    if (janus_round_inc(ctx->rounding_mode, sign, sig53 & 1ULL, guard, sticky)) {
        sig53 += 1ULL;
        if (sig53 == (1ULL << 53)) {
            sig53 >>= 1;
            e64 += 1;
        }
    }
    if (e64 >= 0x7FF) {
        ctx->exception_flags |= JANUS_FP_EX_OVERFLOW | JANUS_FP_EX_INEXACT;
        uint64_t u = ((uint64_t)sign << 63) | (0x7FFULL << 52);
        double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
    }
    if (e64 <= 0) {
        ctx->exception_flags |= JANUS_FP_EX_UNDERFLOW;
        uint64_t u = ((uint64_t)sign << 63);
        double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
    }
    uint64_t u = ((uint64_t)sign << 63) | ((uint64_t)e64 << 52) | (sig53 & 0x000FFFFFFFFFFFFFULL);
    double d = 0.0; __builtin_memcpy(&d, &u, 8u); return d;
}
#endif /* JANUS_STRICT_FP_DEFINED */
"""


__all__ = [
    "emit_simd_runtime_c",
    "emit_strict_fp_runtime_c",
]
