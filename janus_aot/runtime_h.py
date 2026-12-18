"""Portable C runtime header emitted alongside JANUS-AOT lifted drivers.

Designed for:
  - Freestanding Windows PE32+ x86-64 / ARM64 kernel .sys compilation (no libc needed!)
  - Native macOS ARM64 / Linux host execution for differential certification & live device tests
  - Reentrant, SMP/IRQL-safe stack-allocated CPU contexts
  - Guaranteed tail calls (JANUS_MUSTTAIL) so kernel stack never grows across guest calls
  - Compact virtual guest memory router with volatile MMIO & <4 GB DMA support
  - Bit-exact x86-32 EFLAGS (CF, PF, AF, ZF, SF, OF, DF)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

RUNTIME_HEADER = r'''/* JANUS-AOT Portable Ring-0 Lifted Driver Runtime Header (Apache-2.0) */
#ifndef JANUS_AOT_RUNTIME_H
#define JANUS_AOT_RUNTIME_H

#include <stdint.h>
#include <stddef.h>

#if defined(__clang__) && !defined(JANUS_NO_MUSTTAIL)
#define JANUS_MUSTTAIL __attribute__((musttail))
#else
#define JANUS_MUSTTAIL
#endif

#if defined(__GNUC__) || defined(__clang__)
#define JANUS_INLINE static inline __attribute__((always_inline))
#define JANUS_NOINLINE __attribute__((noinline))
#else
#define JANUS_INLINE static inline
#define JANUS_NOINLINE
#endif

/* Sentinel guest return address indicating return to native C host caller */
#define JANUS_RET_SENTINEL  0xFFFFFFF0u
#define JANUS_IMPORT_BASE   0xFF000000u
#define JANUS_IMPORT_MASK   0xFF000000u

/* Guest memory region flags */
#define JANUS_MEM_RAM       0x00000001u
#define JANUS_MEM_RO        0x00000002u
#define JANUS_MEM_MMIO      0x00000004u

#define JANUS_MAX_MEM_REGIONS 32


/* All mapped RAM writers for this bus participate. DMA/backing changes outside
 * the bus must invalidate the monitor before resuming guest execution. */
typedef struct {
    unsigned busy;
    const void *owner;
    uint8_t *host;
    uint32_t width;
    uint64_t token;
} janus_monitor_t;
JANUS_INLINE void janus_mon_lock(janus_monitor_t *m) {
    while (__atomic_exchange_n(&m->busy, 1u, __ATOMIC_ACQUIRE)) {}
}
JANUS_INLINE void janus_mon_unlock(janus_monitor_t *m) {
    __atomic_store_n(&m->busy, 0u, __ATOMIC_RELEASE);
}
JANUS_INLINE void janus_mon_invalidate_locked(janus_monitor_t *m, uint8_t *p, unsigned n) {
    if (m->owner && ((uintptr_t)p - (uintptr_t)m->host < m->width ||
                     (uintptr_t)m->host - (uintptr_t)p < n)) m->owner = 0;
}
JANUS_INLINE void janus_mon_write(janus_monitor_t *m, uint8_t *p, unsigned n) {
    janus_mon_lock(m);
    janus_mon_invalidate_locked(m, p, n);
}
JANUS_INLINE uint64_t janus_mon_load_locked(const uint8_t *p, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8*i);
    return v;
}
JANUS_INLINE uint64_t janus_mon_read(janus_monitor_t *m, const uint8_t *p, unsigned n) {
    if (!p) return 0;
    janus_mon_lock(m);
    uint64_t v = janus_mon_load_locked(p, n);
    janus_mon_unlock(m);
    return v;
}
typedef enum {
    JANUS_RMW_ADD, JANUS_RMW_CLR, JANUS_RMW_XOR, JANUS_RMW_OR, JANUS_RMW_SMAX,
    JANUS_RMW_SMIN, JANUS_RMW_UMAX, JANUS_RMW_UMIN, JANUS_RMW_SWAP,
    JANUS_RMW_AND, JANUS_RMW_CAS
} janus_rmw_op_t;
/* One critical section with ordinary RAM accesses and exclusives. Use
 * stronger ordering for all variants, including acquire/release encodings. */
JANUS_INLINE uint64_t janus_mon_rmw(janus_monitor_t *m, uint8_t *p, unsigned n,
                                   janus_rmw_op_t op, uint64_t v, uint64_t expected) {
    uint64_t sign = 1ull << (8*n - 1), mask = sign | (sign - 1);
    v &= mask;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    janus_mon_lock(m);
    uint64_t old = janus_mon_load_locked(p, n), next = v;
    switch (op) {
    case JANUS_RMW_ADD: next = old + v; break;
    case JANUS_RMW_CLR: next = old & ~v; break;
    case JANUS_RMW_XOR: next = old ^ v; break;
    case JANUS_RMW_OR: next = old | v; break;
    case JANUS_RMW_AND: next = old & v; break;
    case JANUS_RMW_SMAX: next = (old ^ sign) > (v ^ sign) ? old : v; break;
    case JANUS_RMW_SMIN: next = (old ^ sign) < (v ^ sign) ? old : v; break;
    case JANUS_RMW_UMAX: next = old > v ? old : v; break;
    case JANUS_RMW_UMIN: next = old < v ? old : v; break;
    case JANUS_RMW_SWAP: case JANUS_RMW_CAS: break;
    }
    if (op != JANUS_RMW_CAS || old == (expected & mask)) {
        janus_mon_invalidate_locked(m, p, n);
        for (unsigned i = 0; i < n; ++i) p[i] = (uint8_t)(next >> (8*i));
    }
    janus_mon_unlock(m);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return old;
}
JANUS_INLINE uint64_t janus_mon_access(janus_monitor_t *m, const void *cpu, uint64_t *token,
                                      uint8_t *p, unsigned n, int store, uint64_t v) {
    janus_mon_lock(m);
    uint64_t result = 0;
    if (!store) {
        result = janus_mon_load_locked(p, n);
        m->owner = cpu; m->host = p; m->width = n;
        if (!++m->token) ++m->token;
        *token = m->token;
    } else {
        result = !(m->owner == cpu && m->host == p && m->width == n && *token == m->token);
        if (!result) for (unsigned i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8*i));
        if (m->owner == cpu) m->owner = 0;
        *token = 0;
    }
    janus_mon_unlock(m);
    return result;
}

typedef struct janus_mem_region {
    uint32_t base;
    uint32_t size;
    uint8_t *host;
    uint32_t flags;
} janus_mem_region_t;

typedef struct janus_bus janus_bus_t;

typedef uint32_t (*janus_port_in_fn)(janus_bus_t *bus, uint16_t port, int width);
typedef void     (*janus_port_out_fn)(janus_bus_t *bus, uint16_t port, uint32_t val, int width);
typedef uint32_t (*janus_mmio_r_fn)(janus_bus_t *bus, uint32_t addr, int width);
typedef void     (*janus_mmio_w_fn)(janus_bus_t *bus, uint32_t addr, uint32_t val, int width);

struct janus_bus {
    janus_mem_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_port_in_fn  port_in;
    janus_port_out_fn port_out;
    janus_mmio_r_fn   mmio_read;
    janus_mmio_w_fn   mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint32_t last_fault_addr;
    uint32_t trap_count;
    uint32_t last_trap_target;
    janus_monitor_t monitor;
};

static inline int janus_bus_map(janus_bus_t *bus, uint32_t base, uint32_t size,
                                uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_mem_region_t *r = &bus->regions[bus->region_count++];
    r->base = base;
    r->size = size;
    r->host = host;
    r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_bus_translate(janus_bus_t *bus, uint32_t addr,
                                                   uint32_t len, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_mem_region_t *r = &bus->regions[i];
        uint32_t off = addr - r->base;
        if (addr >= r->base && off < r->size && len <= r->size - off) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + off) : (uint8_t *)0;
        }
    }
    bus->fault_count++;
    bus->last_fault_addr = addr;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}

/* Portable unaligned little-endian memory accesses (volatile-safe for MMIO/DMA) */
static JANUS_NOINLINE uint8_t janus_mem_r8(janus_bus_t *bus, uint32_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1);
        return p ? *(volatile uint8_t *)p : 0;
    }
    if (!p) return 0;
    return *p;
}

static JANUS_NOINLINE uint16_t janus_mem_r16(janus_bus_t *bus, uint32_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2);
        return p ? *(volatile uint16_t *)p : 0;
    }
    if (!p) return 0;
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static JANUS_NOINLINE uint32_t janus_mem_r32(janus_bus_t *bus, uint32_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return bus->mmio_read(bus, addr, 4);
        return p ? *(volatile uint32_t *)p : 0;
    }
    if (!p) return 0;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static JANUS_NOINLINE uint64_t janus_mem_r64(janus_bus_t *bus, uint32_t addr) {
    uint64_t lo = janus_mem_r32(bus, addr);
    uint64_t hi = janus_mem_r32(bus, addr + 4u);
    return lo | (hi << 32);
}

static JANUS_NOINLINE void janus_mem_w8(janus_bus_t *bus, uint32_t addr, uint8_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 1); return; }
        if (p) *(volatile uint8_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(&bus->monitor, p, 1);
    *p = val;
    janus_mon_unlock(&bus->monitor);
}

static JANUS_NOINLINE void janus_mem_w16(janus_bus_t *bus, uint32_t addr, uint16_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 2); return; }
        if (p) *(volatile uint16_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(&bus->monitor, p, 2);
    p[0] = (uint8_t)(val & 0xFFu);
    p[1] = (uint8_t)((val >> 8) & 0xFFu);
    janus_mon_unlock(&bus->monitor);
}

static JANUS_NOINLINE void janus_mem_w32(janus_bus_t *bus, uint32_t addr, uint32_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 4); return; }
        if (p) *(volatile uint32_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(&bus->monitor, p, 4);
    p[0] = (uint8_t)(val & 0xFFu);
    p[1] = (uint8_t)((val >> 8) & 0xFFu);
    p[2] = (uint8_t)((val >> 16) & 0xFFu);
    p[3] = (uint8_t)((val >> 24) & 0xFFu);
    janus_mon_unlock(&bus->monitor);
}

static JANUS_NOINLINE void janus_mem_w64(janus_bus_t *bus, uint32_t addr, uint64_t val) {
    janus_mem_w32(bus, addr, (uint32_t)(val & 0xFFFFFFFFu));
    janus_mem_w32(bus, addr + 4u, (uint32_t)(val >> 32));
}

/* ============================================================================
 * x86-32 Reentrant CPU State & Exact EFLAGS Semantics
 * ============================================================================ */

#define X86_EAX 0
#define X86_ECX 1
#define X86_EDX 2
#define X86_EBX 3
#define X86_ESP 4
#define X86_EBP 5
#define X86_ESI 6
#define X86_EDI 7

#define X86_CF  0x0001u
#define X86_PF  0x0004u
#define X86_AF  0x0010u
#define X86_ZF  0x0040u
#define X86_SF  0x0080u
#define X86_IF  0x0200u
#define X86_DF  0x0400u
#define X86_OF  0x0800u
#define X86_ARITH_MASK (X86_CF | X86_PF | X86_AF | X86_ZF | X86_SF | X86_OF)

typedef struct janus_x86_cpu janus_x86_cpu_t;
typedef void (*janus_x86_import_fn)(janus_x86_cpu_t *c, uint32_t import_id);
typedef void (*janus_x86_vmm_fn)(janus_x86_cpu_t *c, uint32_t service_id);

struct janus_x86_cpu {
    uint32_t r[8];
    uint32_t eflags;
    uint32_t eip;
    uint32_t fs_base;
    janus_bus_t *bus;
    janus_x86_import_fn on_import;
    janus_x86_vmm_fn    on_vmm;
    int halted;
    uint64_t block_count;
    uint64_t fp_xmm_lo[8];
    uint64_t fp_xmm_hi[8];
    double fp_fpu_st[8];
    int fp_fpu_top;
    uint16_t fp_fpu_cw;
    uint16_t fp_fpu_sw;
    uint32_t mxcsr_flags;
    unsigned fp_cw_set;
};

/* Register accessors */
JANUS_INLINE uint32_t x86_r32(const janus_x86_cpu_t *c, int i) { return c->r[i]; }
JANUS_INLINE uint16_t x86_r16(const janus_x86_cpu_t *c, int i) { return (uint16_t)(c->r[i] & 0xFFFFu); }
JANUS_INLINE uint8_t  x86_r8l(const janus_x86_cpu_t *c, int i) { return (uint8_t)(c->r[i] & 0xFFu); }
JANUS_INLINE uint8_t  x86_r8h(const janus_x86_cpu_t *c, int i) { return (uint8_t)((c->r[i] >> 8) & 0xFFu); }

JANUS_INLINE void x86_w32(janus_x86_cpu_t *c, int i, uint32_t v) { c->r[i] = v; }
JANUS_INLINE void x86_w16(janus_x86_cpu_t *c, int i, uint16_t v) {
    c->r[i] = (c->r[i] & 0xFFFF0000u) | (uint32_t)v;
}
JANUS_INLINE void x86_w8l(janus_x86_cpu_t *c, int i, uint8_t v) {
    c->r[i] = (c->r[i] & 0xFFFFFF00u) | (uint32_t)v;
}
JANUS_INLINE void x86_w8h(janus_x86_cpu_t *c, int i, uint8_t v) {
    c->r[i] = (c->r[i] & 0xFFFF00FFu) | ((uint32_t)v << 8);
}

/* Parity of low 8 bits (1 if even number of 1 bits) */
JANUS_INLINE uint32_t x86_parity(uint8_t v) {
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (v & 1u) ? 0u : X86_PF;
}

JANUS_INLINE uint32_t x86_szp(uint32_t res, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t sign = 1u << (bits - 1);
    uint32_t r = res & mask;
    return ((r == 0u) ? X86_ZF : 0u) | ((r & sign) ? X86_SF : 0u) | x86_parity((uint8_t)r);
}

static JANUS_NOINLINE uint32_t x86_add_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t b, uint32_t cin, int bits) {
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFull : ((1ull << bits) - 1ull);
    uint64_t sign = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask, uc = cin & 1ull;
    uint64_t full = ua + ub + uc;
    uint32_t res = (uint32_t)(full & mask);
    uint32_t fl = x86_szp(res, bits);
    if (full > mask) fl |= X86_CF;
    if (((ua ^ ub ^ full) & 0x10ull) != 0) fl |= X86_AF;
    if ((~(ua ^ ub) & (ua ^ full) & sign) != 0) fl |= X86_OF;
    c->eflags = (c->eflags & ~X86_ARITH_MASK) | fl;
    return res;
}

static JANUS_NOINLINE uint32_t x86_sub_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t b, uint32_t bin, int bits) {
    uint64_t mask = (bits == 32) ? 0xFFFFFFFFull : ((1ull << bits) - 1ull);
    uint64_t sign = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask, uc = bin & 1ull;
    uint64_t full = ua - ub - uc;
    uint32_t res = (uint32_t)(full & mask);
    uint32_t fl = x86_szp(res, bits);
    if (ua < ub + uc) fl |= X86_CF;
    if (((ua ^ ub ^ full) & 0x10ull) != 0) fl |= X86_AF;
    if (((ua ^ ub) & (ua ^ full) & sign) != 0) fl |= X86_OF;
    c->eflags = (c->eflags & ~X86_ARITH_MASK) | fl;
    return res;
}

/* INC / DEC preserve CF */
static JANUS_NOINLINE uint32_t x86_inc_flags(janus_x86_cpu_t *c, uint32_t a, int bits) {
    uint32_t saved_cf = c->eflags & X86_CF;
    uint32_t res = x86_add_flags(c, a, 1u, 0u, bits);
    c->eflags = (c->eflags & ~X86_CF) | saved_cf;
    return res;
}

static JANUS_NOINLINE uint32_t x86_dec_flags(janus_x86_cpu_t *c, uint32_t a, int bits) {
    uint32_t saved_cf = c->eflags & X86_CF;
    uint32_t res = x86_sub_flags(c, a, 1u, 0u, bits);
    c->eflags = (c->eflags & ~X86_CF) | saved_cf;
    return res;
}

static JANUS_NOINLINE uint32_t x86_logic_flags(janus_x86_cpu_t *c, uint32_t res, int bits) {
    c->eflags = (c->eflags & ~X86_ARITH_MASK) | x86_szp(res, bits);
    return res & ((bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u));
}

static JANUS_NOINLINE uint32_t x86_shl_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    cnt &= 31u;
    uint32_t ua = a & mask;
    if (cnt == 0u) return ua;
    uint32_t res = (cnt >= (uint32_t)bits) ? 0u : ((ua << cnt) & mask);
    uint32_t cf = (cnt <= (uint32_t)bits) ? ((ua >> (bits - cnt)) & 1u) : 0u;
    uint32_t fl = x86_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        uint32_t msb = (res >> (bits - 1)) & 1u;
        if (msb ^ cf) fl |= X86_OF;
    }
    c->eflags = (c->eflags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint32_t x86_shr_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    cnt &= 31u;
    uint32_t ua = a & mask;
    if (cnt == 0u) return ua;
    uint32_t res = (cnt >= (uint32_t)bits) ? 0u : (ua >> cnt);
    uint32_t cf = (cnt <= (uint32_t)bits) ? ((ua >> (cnt - 1u)) & 1u) : 0u;
    uint32_t fl = x86_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        if ((ua >> (bits - 1)) & 1u) fl |= X86_OF;
    }
    c->eflags = (c->eflags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint32_t x86_sar_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    cnt &= 31u;
    int32_t sa = (bits == 8) ? (int32_t)(int8_t)a :
                 (bits == 16) ? (int32_t)(int16_t)a : (int32_t)a;
    if (cnt == 0u) return a & mask;
    uint32_t res;
    uint32_t cf;
    if (cnt >= (uint32_t)bits) {
        res = (sa < 0) ? mask : 0u;
        cf = (sa < 0) ? 1u : 0u;
    } else {
        /* Portable arithmetic right shift without UB */
        uint32_t ua = (uint32_t)sa;
        res = ((sa < 0) ? ((ua >> cnt) | (~0u << (32u - cnt))) : (ua >> cnt)) & mask;
        cf = (ua >> (cnt - 1u)) & 1u;
    }
    uint32_t fl = x86_szp(res, bits) | (cf ? X86_CF : 0u);
    /* For cnt==1, SAR clears OF */
    c->eflags = (c->eflags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint32_t x86_rol_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint32_t res = eff ? (((ua << eff) | (ua >> (bits - eff))) & mask) : ua;
    uint32_t cf = res & 1u;
    c->eflags = (c->eflags & ~X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t msb = (res >> (bits - 1)) & 1u;
        c->eflags = (c->eflags & ~X86_OF) | ((msb ^ cf) ? X86_OF : 0u);
    }
    return res;
}

static JANUS_NOINLINE uint32_t x86_ror_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint32_t res = eff ? (((ua >> eff) | (ua << (bits - eff))) & mask) : ua;
    uint32_t cf = (res >> (bits - 1)) & 1u;
    c->eflags = (c->eflags & ~X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t b1 = (res >> (bits - 1)) & 1u;
        uint32_t b2 = (res >> (bits - 2)) & 1u;
        c->eflags = (c->eflags & ~X86_OF) | ((b1 ^ b2) ? X86_OF : 0u);
    }
    return res;
}

static JANUS_NOINLINE uint32_t x86_rcl_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)(bits + 1);
    uint32_t cf = (c->eflags & X86_CF) ? 1u : 0u;
    uint32_t res = ua;
    for (uint32_t i = 0; i < eff; ++i) {
        uint32_t msb = (res >> (bits - 1)) & 1u;
        res = ((res << 1) | cf) & mask;
        cf = msb;
    }
    c->eflags = (c->eflags & ~X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t msb = (res >> (bits - 1)) & 1u;
        c->eflags = (c->eflags & ~X86_OF) | ((msb ^ cf) ? X86_OF : 0u);
    }
    return res;
}

static JANUS_NOINLINE uint32_t x86_rcr_flags(janus_x86_cpu_t *c, uint32_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t old_cf = (c->eflags & X86_CF) ? 1u : 0u;
    uint32_t eff = raw_cnt % (uint32_t)(bits + 1);
    uint32_t cf = old_cf;
    uint32_t res = ua;
    for (uint32_t i = 0; i < eff; ++i) {
        uint32_t lsb = res & 1u;
        res = (res >> 1) | (cf << (bits - 1));
        cf = lsb;
    }
    c->eflags = (c->eflags & ~X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t old_msb = (ua >> (bits - 1)) & 1u;
        c->eflags = (c->eflags & ~X86_OF) | ((old_msb ^ old_cf) ? X86_OF : 0u);
    }
    return res;
}

static JANUS_NOINLINE uint32_t x86_shld_flags(janus_x86_cpu_t *c, uint32_t dst, uint32_t src, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    cnt &= 31u;
    uint32_t d = dst & mask, s = src & mask;
    if (cnt == 0u) return d;
    uint32_t res;
    uint32_t cf;
    if (cnt < (uint32_t)bits) {
        res = ((d << cnt) | (s >> (bits - cnt))) & mask;
        cf = (d >> (bits - cnt)) & 1u;
    } else if (cnt == (uint32_t)bits) {
        res = s;
        cf = d & 1u;
    } else {
        uint32_t r2 = cnt - (uint32_t)bits;
        res = (s << r2) & mask;
        cf = (s >> (bits - r2)) & 1u;
    }
    uint32_t fl = x86_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        if (((d ^ res) >> (bits - 1)) & 1u) fl |= X86_OF;
    }
    c->eflags = (c->eflags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint32_t x86_shrd_flags(janus_x86_cpu_t *c, uint32_t dst, uint32_t src, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    cnt &= 31u;
    uint32_t d = dst & mask, s = src & mask;
    if (cnt == 0u) return d;
    uint32_t res;
    uint32_t cf;
    if (cnt < (uint32_t)bits) {
        res = ((d >> cnt) | (s << (bits - cnt))) & mask;
        cf = (d >> (cnt - 1u)) & 1u;
    } else if (cnt == (uint32_t)bits) {
        res = s;
        cf = (d >> (bits - 1)) & 1u;
    } else {
        uint32_t r2 = cnt - (uint32_t)bits;
        res = (s >> r2) & mask;
        cf = (s >> (r2 - 1u)) & 1u;
    }
    uint32_t fl = x86_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        if (((d ^ res) >> (bits - 1)) & 1u) fl |= X86_OF;
    }
    c->eflags = (c->eflags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

/* Condition predicates */
JANUS_INLINE int x86_cc_o(const janus_x86_cpu_t *c)  { return (c->eflags & X86_OF) != 0; }
JANUS_INLINE int x86_cc_b(const janus_x86_cpu_t *c)  { return (c->eflags & X86_CF) != 0; }
JANUS_INLINE int x86_cc_e(const janus_x86_cpu_t *c)  { return (c->eflags & X86_ZF) != 0; }
JANUS_INLINE int x86_cc_be(const janus_x86_cpu_t *c) { return (c->eflags & (X86_CF | X86_ZF)) != 0; }
JANUS_INLINE int x86_cc_s(const janus_x86_cpu_t *c)  { return (c->eflags & X86_SF) != 0; }
JANUS_INLINE int x86_cc_p(const janus_x86_cpu_t *c)  { return (c->eflags & X86_PF) != 0; }
JANUS_INLINE int x86_cc_l(const janus_x86_cpu_t *c)  {
    return (((c->eflags & X86_SF) != 0) != ((c->eflags & X86_OF) != 0));
}
JANUS_INLINE int x86_cc_le(const janus_x86_cpu_t *c) {
    return ((c->eflags & X86_ZF) != 0) || x86_cc_l(c);
}

/* Guest stack helpers (4-byte slots for 32-bit x86) */
static JANUS_NOINLINE void x86_push32(janus_x86_cpu_t *c, uint32_t v) {
    c->r[X86_ESP] -= 4u;
    janus_mem_w32(c->bus, c->r[X86_ESP], v);
}
static JANUS_NOINLINE uint32_t x86_pop32(janus_x86_cpu_t *c) {
    uint32_t v = janus_mem_r32(c->bus, c->r[X86_ESP]);
    c->r[X86_ESP] += 4u;
    return v;
}
static JANUS_NOINLINE void x86_push16(janus_x86_cpu_t *c, uint16_t v) {
    c->r[X86_ESP] -= 2u;
    janus_mem_w16(c->bus, c->r[X86_ESP], v);
}
static JANUS_NOINLINE uint16_t x86_pop16(janus_x86_cpu_t *c) {
    uint16_t v = janus_mem_r16(c->bus, c->r[X86_ESP]);
    c->r[X86_ESP] += 2u;
    return v;
}

/* Ring-0 Port I/O */
JANUS_INLINE uint32_t x86_port_in(janus_x86_cpu_t *c, uint16_t port, int width) {
    return (c->bus && c->bus->port_in) ? c->bus->port_in(c->bus, port, width) : 0xFFFFFFFFu;
}
JANUS_INLINE void x86_port_out(janus_x86_cpu_t *c, uint16_t port, uint32_t val, int width) {
    if (c->bus && c->bus->port_out) c->bus->port_out(c->bus, port, val, width);
}

/* ============================================================================
 * MIPS R4000 / MIPS32-64 LE Reentrant CPU State
 * ============================================================================ */

typedef struct janus_mips_cpu janus_mips_cpu_t;
typedef void (*janus_mips_import_fn)(janus_mips_cpu_t *c, uint32_t import_id);

struct janus_mips_cpu {
    uint64_t gpr[32]; /* gpr[0] is always 0 */
    uint64_t hi;
    uint64_t lo;
    uint32_t pc;
    janus_bus_t *bus;
    janus_mips_import_fn on_import;
    int halted;
    uint64_t block_count;
};

/* ============================================================================
 * DEC Alpha AXP 64-bit RISC LE Reentrant CPU State
 * ============================================================================ */

typedef struct janus_alpha_cpu janus_alpha_cpu_t;
typedef void (*janus_alpha_import_fn)(janus_alpha_cpu_t *c, uint32_t import_id);

struct janus_alpha_cpu {
    uint64_t r[32]; /* r[31] is always 0 (zero register) */
    uint32_t pc;
    janus_bus_t *bus;
    janus_alpha_import_fn on_import;
    int halted;
    uint64_t block_count;
};

static JANUS_NOINLINE uint64_t alpha_cmpbge(uint64_t a, uint64_t b) {
    uint64_t out = 0;
    for (int i = 0; i < 8; ++i) {
        if (((a >> (i * 8)) & 0xFFull) >= ((b >> (i * 8)) & 0xFFull)) out |= (1ull << i);
    }
    return out;
}

static JANUS_NOINLINE uint64_t alpha_zap(uint64_t a, uint64_t mask8, int invert) {
    uint64_t out = 0;
    for (int i = 0; i < 8; ++i) {
        int bit = (int)((mask8 >> i) & 1ull);
        int keep = invert ? bit : !bit;
        if (keep) out |= (a & (0xFFull << (i * 8)));
    }
    return out;
}

/* ============================================================================
 * PowerPC 32-bit LE Reentrant CPU State
 * ============================================================================ */

typedef struct janus_ppc_cpu janus_ppc_cpu_t;
typedef void (*janus_ppc_import_fn)(janus_ppc_cpu_t *c, uint32_t import_id);

struct janus_ppc_cpu {
    uint32_t gpr[32];
    uint32_t cr;
    uint32_t lr;
    uint32_t ctr;
    uint32_t xer;
    uint32_t pc;
    janus_bus_t *bus;
    janus_ppc_import_fn on_import;
    int halted;
    uint64_t block_count;
};

#ifdef JANUS_NEED_X64_RUNTIME
/* ============================================================================
 * x86-64 (PE32+ AMD64) Reentrant CPU State, 64-bit Bus & Exact RFLAGS
 * ============================================================================ */

#define JANUS_X64_RET_SENTINEL  0xFFFFFFFFFFFFFFF0ull
#define JANUS_X64_IMPORT_BASE   0xFFFF000000000000ull
#define JANUS_X64_IMPORT_MASK   0xFFFF000000000000ull

typedef struct janus_x64_mem_region {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_x64_mem_region_t;

typedef struct janus_x64_bus janus_x64_bus_t;

typedef uint32_t (*janus_x64_port_in_fn)(janus_x64_bus_t *bus, uint16_t port, int width);
typedef void     (*janus_x64_port_out_fn)(janus_x64_bus_t *bus, uint16_t port, uint32_t val, int width);
typedef uint64_t (*janus_x64_mmio_r_fn)(janus_x64_bus_t *bus, uint64_t addr, int width);
typedef void     (*janus_x64_mmio_w_fn)(janus_x64_bus_t *bus, uint64_t addr, uint64_t val, int width);

struct janus_x64_bus {
    janus_x64_mem_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_x64_port_in_fn  port_in;
    janus_x64_port_out_fn port_out;
    janus_x64_mmio_r_fn   mmio_read;
    janus_x64_mmio_w_fn   mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint64_t last_fault_addr;
    uint32_t trap_count;
    uint64_t last_trap_target;
};

static inline int janus_x64_bus_map(janus_x64_bus_t *bus, uint64_t base, uint64_t size,
                                    uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_x64_mem_region_t *r = &bus->regions[bus->region_count++];
    r->base = base;
    r->size = size;
    r->host = host;
    r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_x64_bus_translate(janus_x64_bus_t *bus, uint64_t addr,
                                                       uint64_t len, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_x64_mem_region_t *r = &bus->regions[i];
        uint64_t off = addr - r->base;
        if (addr >= r->base && off < r->size && len <= r->size - off) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + off) : (uint8_t *)0;
        }
    }
    bus->fault_count++;
    bus->last_fault_addr = addr;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}

static JANUS_NOINLINE uint8_t janus_x64_mem_r8(janus_x64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1);
        return p ? *(volatile uint8_t *)p : 0;
    }
    return p ? *p : 0;
}
static JANUS_NOINLINE uint16_t janus_x64_mem_r16(janus_x64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2);
        return p ? *(volatile uint16_t *)p : 0;
    }
    if (!p) return 0;
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static JANUS_NOINLINE uint32_t janus_x64_mem_r32(janus_x64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint32_t)bus->mmio_read(bus, addr, 4);
        return p ? *(volatile uint32_t *)p : 0;
    }
    if (!p) return 0;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static JANUS_NOINLINE uint64_t janus_x64_mem_r64(janus_x64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return bus->mmio_read(bus, addr, 8);
        return p ? *(volatile uint64_t *)p : 0;
    }
    if (!p) return 0;
    uint64_t lo = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    uint64_t hi = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
    return lo | (hi << 32);
}

static JANUS_NOINLINE void janus_x64_mem_w8(janus_x64_bus_t *bus, uint64_t addr, uint8_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 1); return; }
        if (p) *(volatile uint8_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    *p = val;
}
static JANUS_NOINLINE void janus_x64_mem_w16(janus_x64_bus_t *bus, uint64_t addr, uint16_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 2); return; }
        if (p) *(volatile uint16_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(val & 0xFFu); p[1] = (uint8_t)((val >> 8) & 0xFFu);
}
static JANUS_NOINLINE void janus_x64_mem_w32(janus_x64_bus_t *bus, uint64_t addr, uint32_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 4); return; }
        if (p) *(volatile uint32_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(val & 0xFFu); p[1] = (uint8_t)((val >> 8) & 0xFFu);
    p[2] = (uint8_t)((val >> 16) & 0xFFu); p[3] = (uint8_t)((val >> 24) & 0xFFu);
}
static JANUS_NOINLINE void janus_x64_mem_w64(janus_x64_bus_t *bus, uint64_t addr, uint64_t val) {
    uint32_t fl = 0;
    uint8_t *p = janus_x64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 8); return; }
        if (p) *(volatile uint64_t *)p = val;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((val >> (i * 8)) & 0xFFu);
}

#define X64_RAX 0
#define X64_RCX 1
#define X64_RDX 2
#define X64_RBX 3
#define X64_RSP 4
#define X64_RBP 5
#define X64_RSI 6
#define X64_RDI 7
#define X64_R8  8
#define X64_R9  9
#define X64_R10 10
#define X64_R11 11
#define X64_R12 12
#define X64_R13 13
#define X64_R14 14
#define X64_R15 15

typedef struct janus_x64_cpu janus_x64_cpu_t;
typedef void (*janus_x64_import_fn)(janus_x64_cpu_t *c, uint32_t import_id);

struct janus_x64_cpu {
    uint64_t r[16];
    uint64_t rip;
    uint64_t rflags;
    janus_x64_bus_t *bus;
    janus_x64_import_fn on_import;
    int halted;
    uint64_t block_count;
    uint64_t fs_base;
    uint64_t gs_base;
    uint64_t fp_xmm_lo[16];
    uint64_t fp_xmm_hi[16];
    uint64_t fp_ymm_hi_lo[16];
    uint64_t fp_ymm_hi_hi[16];
    double fp_st[8];
    unsigned fp_ftop;
    uint16_t fp_fcw;
    uint32_t mxcsr_flags;
    unsigned fp_cw_set;
};

JANUS_INLINE uint64_t x64_r64(const janus_x64_cpu_t *c, int idx) { return c->r[idx]; }
JANUS_INLINE uint32_t x64_r32(const janus_x64_cpu_t *c, int idx) { return (uint32_t)c->r[idx]; }
JANUS_INLINE uint16_t x64_r16(const janus_x64_cpu_t *c, int idx) { return (uint16_t)c->r[idx]; }
JANUS_INLINE uint8_t  x64_r8l(const janus_x64_cpu_t *c, int idx) { return (uint8_t)c->r[idx]; }
JANUS_INLINE uint8_t  x64_r8h(const janus_x64_cpu_t *c, int idx) { return (uint8_t)(c->r[idx] >> 8); }

JANUS_INLINE void x64_w64(janus_x64_cpu_t *c, int idx, uint64_t v) { c->r[idx] = v; }
JANUS_INLINE void x64_w32(janus_x64_cpu_t *c, int idx, uint32_t v) { c->r[idx] = (uint64_t)v; } /* 32-bit write zero-extends! */
JANUS_INLINE void x64_w16(janus_x64_cpu_t *c, int idx, uint16_t v) { c->r[idx] = (c->r[idx] & ~0xFFFFull) | v; }
JANUS_INLINE void x64_w8l(janus_x64_cpu_t *c, int idx, uint8_t v)  { c->r[idx] = (c->r[idx] & ~0xFFull) | v; }
JANUS_INLINE void x64_w8h(janus_x64_cpu_t *c, int idx, uint8_t v)  { c->r[idx] = (c->r[idx] & ~0xFF00ull) | ((uint64_t)v << 8); }

JANUS_INLINE uint64_t x64_mask(int bits) {
    return (bits == 64) ? ~0ull : ((1ull << bits) - 1ull);
}
JANUS_INLINE uint32_t x64_szp(uint64_t res, int bits) {
    uint64_t mask = x64_mask(bits);
    uint64_t sign = 1ull << (bits - 1);
    uint64_t r = res & mask;
    return ((r == 0ull) ? X86_ZF : 0u) | ((r & sign) ? X86_SF : 0u) | x86_parity((uint8_t)r);
}

static JANUS_NOINLINE uint64_t x64_add_flags(janus_x64_cpu_t *c, uint64_t a, uint64_t b, uint64_t cin, int bits) {
    uint64_t mask = x64_mask(bits);
    uint64_t sign = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask, uc = cin & 1ull;
    uint64_t res = (ua + ub + uc) & mask;
    uint32_t fl = x64_szp(res, bits);
    if (bits == 64) {
        uint64_t s1 = ua + ub;
        int cf = (s1 < ua) || (s1 + uc < s1);
        if (cf) fl |= X86_CF;
    } else {
        if (ua + ub + uc > mask) fl |= X86_CF;
    }
    if (((ua ^ ub ^ res) & 0x10ull) != 0) fl |= X86_AF;
    if ((~(ua ^ ub) & (ua ^ res) & sign) != 0) fl |= X86_OF;
    c->rflags = (c->rflags & ~(uint64_t)X86_ARITH_MASK) | fl;
    return res;
}

static JANUS_NOINLINE uint64_t x64_sub_flags(janus_x64_cpu_t *c, uint64_t a, uint64_t b, uint64_t bin, int bits) {
    uint64_t mask = x64_mask(bits);
    uint64_t sign = 1ull << (bits - 1);
    uint64_t ua = a & mask, ub = b & mask, uc = bin & 1ull;
    uint64_t res = (ua - ub - uc) & mask;
    uint32_t fl = x64_szp(res, bits);
    int cf = (ua < ub) || ((ua - ub) < uc);
    if (cf) fl |= X86_CF;
    if (((ua ^ ub ^ res) & 0x10ull) != 0) fl |= X86_AF;
    if (((ua ^ ub) & (ua ^ res) & sign) != 0) fl |= X86_OF;
    c->rflags = (c->rflags & ~(uint64_t)X86_ARITH_MASK) | fl;
    return res;
}

static JANUS_NOINLINE uint64_t x64_inc_flags(janus_x64_cpu_t *c, uint64_t a, int bits) {
    uint64_t saved_cf = c->rflags & X86_CF;
    uint64_t res = x64_add_flags(c, a, 1ull, 0ull, bits);
    c->rflags = (c->rflags & ~(uint64_t)X86_CF) | saved_cf;
    return res;
}
static JANUS_NOINLINE uint64_t x64_dec_flags(janus_x64_cpu_t *c, uint64_t a, int bits) {
    uint64_t saved_cf = c->rflags & X86_CF;
    uint64_t res = x64_sub_flags(c, a, 1ull, 0ull, bits);
    c->rflags = (c->rflags & ~(uint64_t)X86_CF) | saved_cf;
    return res;
}
static JANUS_NOINLINE uint64_t x64_logic_flags(janus_x64_cpu_t *c, uint64_t res, int bits) {
    c->rflags = (c->rflags & ~(uint64_t)X86_ARITH_MASK) | x64_szp(res, bits);
    return res & x64_mask(bits);
}

static JANUS_NOINLINE uint64_t x64_shl_flags(janus_x64_cpu_t *c, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = x64_mask(bits);
    cnt &= (bits == 64) ? 63u : 31u;
    uint64_t ua = a & mask;
    if (cnt == 0u) return ua;
    uint64_t res = (cnt >= (uint32_t)bits) ? 0ull : ((ua << cnt) & mask);
    uint32_t cf = (cnt <= (uint32_t)bits) ? (uint32_t)((ua >> (bits - cnt)) & 1ull) : 0u;
    uint32_t fl = x64_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        uint32_t msb = (uint32_t)((res >> (bits - 1)) & 1ull);
        if (msb ^ cf) fl |= X86_OF;
    }
    c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint64_t x64_shr_flags(janus_x64_cpu_t *c, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = x64_mask(bits);
    cnt &= (bits == 64) ? 63u : 31u;
    uint64_t ua = a & mask;
    if (cnt == 0u) return ua;
    uint64_t res = (cnt >= (uint32_t)bits) ? 0ull : (ua >> cnt);
    uint32_t cf = (cnt <= (uint32_t)bits) ? (uint32_t)((ua >> (cnt - 1u)) & 1ull) : 0u;
    uint32_t fl = x64_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u && ((ua >> (bits - 1)) & 1ull)) fl |= X86_OF;
    c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint64_t x64_sar_flags(janus_x64_cpu_t *c, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = x64_mask(bits);
    cnt &= (bits == 64) ? 63u : 31u;
    int64_t sa = (bits == 8) ? (int64_t)(int8_t)a :
                 (bits == 16) ? (int64_t)(int16_t)a :
                 (bits == 32) ? (int64_t)(int32_t)a : (int64_t)a;
    if (cnt == 0u) return a & mask;
    uint64_t res;
    uint32_t cf;
    if (cnt >= (uint32_t)bits) {
        res = (sa < 0) ? mask : 0ull;
        cf = (sa < 0) ? 1u : 0u;
    } else {
        uint64_t ua = (uint64_t)sa;
        res = ((sa < 0) ? ((ua >> cnt) | (~0ull << (64u - cnt))) : (ua >> cnt)) & mask;
        cf = (uint32_t)((ua >> (cnt - 1u)) & 1ull);
    }
    uint32_t fl = x64_szp(res, bits) | (cf ? X86_CF : 0u);
    c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl;
    return res;
}

static JANUS_NOINLINE uint64_t x64_rol_flags(janus_x64_cpu_t *c, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = x64_mask(bits);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint64_t res = eff ? (((ua << eff) | (ua >> (bits - eff))) & mask) : ua;
    uint32_t cf = (uint32_t)(res & 1ull);
    c->rflags = (c->rflags & ~(uint64_t)X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t msb = (uint32_t)((res >> (bits - 1)) & 1ull);
        c->rflags = (c->rflags & ~(uint64_t)X86_OF) | ((msb ^ cf) ? X86_OF : 0u);
    }
    return res;
}

static JANUS_NOINLINE uint64_t x64_ror_flags(janus_x64_cpu_t *c, uint64_t a, uint32_t cnt, int bits) {
    uint64_t mask = x64_mask(bits);
    uint32_t raw_cnt = cnt & ((bits == 64) ? 63u : 31u);
    uint64_t ua = a & mask;
    if (raw_cnt == 0u) return ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint64_t res = eff ? (((ua >> eff) | (ua << (bits - eff))) & mask) : ua;
    uint32_t cf = (uint32_t)((res >> (bits - 1)) & 1ull);
    c->rflags = (c->rflags & ~(uint64_t)X86_CF) | (cf ? X86_CF : 0u);
    if (raw_cnt == 1u) {
        uint32_t b1 = (uint32_t)((res >> (bits - 1)) & 1ull);
        uint32_t b2 = (uint32_t)((res >> (bits - 2)) & 1ull);
        c->rflags = (c->rflags & ~(uint64_t)X86_OF) | ((b1 ^ b2) ? X86_OF : 0u);
    }
    return res;
}

JANUS_INLINE int x64_cc_o(const janus_x64_cpu_t *c)  { return (c->rflags & X86_OF) != 0; }
JANUS_INLINE int x64_cc_b(const janus_x64_cpu_t *c)  { return (c->rflags & X86_CF) != 0; }
JANUS_INLINE int x64_cc_e(const janus_x64_cpu_t *c)  { return (c->rflags & X86_ZF) != 0; }
JANUS_INLINE int x64_cc_be(const janus_x64_cpu_t *c) { return (c->rflags & (X86_CF | X86_ZF)) != 0; }
JANUS_INLINE int x64_cc_s(const janus_x64_cpu_t *c)  { return (c->rflags & X86_SF) != 0; }
JANUS_INLINE int x64_cc_p(const janus_x64_cpu_t *c)  { return (c->rflags & X86_PF) != 0; }
JANUS_INLINE int x64_cc_l(const janus_x64_cpu_t *c)  {
    return (((c->rflags & X86_SF) != 0) != ((c->rflags & X86_OF) != 0));
}
JANUS_INLINE int x64_cc_le(const janus_x64_cpu_t *c) {
    return ((c->rflags & X86_ZF) != 0) || x64_cc_l(c);
}

static JANUS_NOINLINE void x64_push64(janus_x64_cpu_t *c, uint64_t v) {
    c->r[X64_RSP] -= 8ull;
    janus_x64_mem_w64(c->bus, c->r[X64_RSP], v);
}
static JANUS_NOINLINE uint64_t x64_pop64(janus_x64_cpu_t *c) {
    uint64_t v = janus_x64_mem_r64(c->bus, c->r[X64_RSP]);
    c->r[X64_RSP] += 8ull;
    return v;
}
JANUS_INLINE uint32_t x64_port_in(janus_x64_cpu_t *c, uint16_t port, int width) {
    return (c->bus && c->bus->port_in) ? c->bus->port_in(c->bus, port, width) : 0xFFFFFFFFu;
}
JANUS_INLINE void x64_port_out(janus_x64_cpu_t *c, uint16_t port, uint32_t val, int width) {
    if (c->bus && c->bus->port_out) c->bus->port_out(c->bus, port, val, width);
}
#endif /* JANUS_NEED_X64_RUNTIME */

#ifdef JANUS_NEED_IA64_RUNTIME
/* ============================================================================
 * Intel Itanium (IA-64 EPIC) 64-bit Runtime (stack-allocated, SMP/IRQL-safe)
 * ============================================================================ */
#define JANUS_IA64_IMPORT_BASE  0xFFFF000000000000ull
#define JANUS_IA64_IMPORT_MASK  0xFFFFFFFF00000000ull
#define JANUS_IA64_FDESC_BASE   0xFFFF000100000000ull
#define JANUS_IA64_RET_SENTINEL 0xFFFFDEADDEAD0000ull
#define JANUS_IA64_RSE_MASK     2047u

typedef struct janus_ia64_mem_region {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_ia64_mem_region_t;

typedef struct janus_ia64_bus janus_ia64_bus_t;
typedef uint64_t (*janus_ia64_mmio_r_fn)(janus_ia64_bus_t *bus, uint64_t addr, int width);
typedef void     (*janus_ia64_mmio_w_fn)(janus_ia64_bus_t *bus, uint64_t addr, uint64_t val, int width);

struct janus_ia64_bus {
    janus_ia64_mem_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_ia64_mmio_r_fn mmio_read;
    janus_ia64_mmio_w_fn mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint64_t last_fault_addr;
    uint32_t trap_count;
    uint64_t last_trap_target;
};

static inline int janus_ia64_bus_map(janus_ia64_bus_t *bus, uint64_t base, uint64_t size,
                                     uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_ia64_mem_region_t *r = &bus->regions[bus->region_count++];
    r->base = base; r->size = size; r->host = host; r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_ia64_bus_translate_opt(janus_ia64_bus_t *bus, uint64_t addr,
                                                            uint64_t len, uint32_t *out_flags, int speculative) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_ia64_mem_region_t *r = &bus->regions[i];
        uint64_t off = addr - r->base;
        if (addr >= r->base && off < r->size && len <= r->size - off) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + off) : (uint8_t *)0;
        }
    }
    if (!speculative) {
        bus->fault_count++;
        bus->last_fault_addr = addr;
    }
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}
static JANUS_NOINLINE uint8_t *janus_ia64_bus_translate(janus_ia64_bus_t *bus, uint64_t addr,
                                                        uint64_t len, uint32_t *out_flags) {
    return janus_ia64_bus_translate_opt(bus, addr, len, out_flags, 0);
}

static JANUS_NOINLINE uint8_t janus_ia64_mem_r8_s(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate_opt(bus, addr, 1, &fl, 1);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint8_t)bus->mmio_read(bus, addr, 1) : (p ? *(volatile uint8_t *)p : 0); }
    return p ? *p : 0;
}
static JANUS_NOINLINE uint16_t janus_ia64_mem_r16_s(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate_opt(bus, addr, 2, &fl, 1);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint16_t)bus->mmio_read(bus, addr, 2) : (p ? *(volatile uint16_t *)p : 0); }
    if (!p) return 0;
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static JANUS_NOINLINE uint32_t janus_ia64_mem_r32_s(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate_opt(bus, addr, 4, &fl, 1);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint32_t)bus->mmio_read(bus, addr, 4) : (p ? *(volatile uint32_t *)p : 0); }
    if (!p) return 0;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static JANUS_NOINLINE uint64_t janus_ia64_mem_r64_s(janus_ia64_bus_t *bus, uint64_t addr) {
    if ((addr & JANUS_IA64_IMPORT_MASK) == JANUS_IA64_FDESC_BASE) {
        uint64_t off = addr & 0xFFFFFFFFull;
        return ((off & 0xFull) == 0ull) ? (JANUS_IA64_IMPORT_BASE | (off >> 4)) : 0ull;
    }
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate_opt(bus, addr, 8, &fl, 1);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? bus->mmio_read(bus, addr, 8) : (p ? *(volatile uint64_t *)p : 0); }
    if (!p) return 0;
    uint64_t lo = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    uint64_t hi = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
    return lo | (hi << 32);
}

static JANUS_NOINLINE uint8_t janus_ia64_mem_r8(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint8_t)bus->mmio_read(bus, addr, 1) : (p ? *(volatile uint8_t *)p : 0); }
    return p ? *p : 0;
}
static JANUS_NOINLINE uint16_t janus_ia64_mem_r16(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint16_t)bus->mmio_read(bus, addr, 2) : (p ? *(volatile uint16_t *)p : 0); }
    if (!p) return 0;
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static JANUS_NOINLINE uint32_t janus_ia64_mem_r32(janus_ia64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? (uint32_t)bus->mmio_read(bus, addr, 4) : (p ? *(volatile uint32_t *)p : 0); }
    if (!p) return 0;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static JANUS_NOINLINE uint64_t janus_ia64_mem_r64(janus_ia64_bus_t *bus, uint64_t addr) {
    /* Synthetic Windows IA-64 import function descriptors {code_va=IMPORT_BASE|idx, gp=0} */
    if ((addr & JANUS_IA64_IMPORT_MASK) == JANUS_IA64_FDESC_BASE) {
        uint64_t off = addr & 0xFFFFFFFFull;
        if ((off & 0xFull) == 0ull) return JANUS_IA64_IMPORT_BASE | (off >> 4);
        return 0ull;
    }
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { return bus->mmio_read ? bus->mmio_read(bus, addr, 8) : (p ? *(volatile uint64_t *)p : 0); }
    if (!p) return 0;
    uint64_t lo = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    uint64_t hi = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
    return lo | (hi << 32);
}

static JANUS_NOINLINE void janus_ia64_mem_w8(janus_ia64_bus_t *bus, uint64_t addr, uint8_t val) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 1); return; } if (p) *(volatile uint8_t *)p = val; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    *p = val;
}
static JANUS_NOINLINE void janus_ia64_mem_w16(janus_ia64_bus_t *bus, uint64_t addr, uint16_t val) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 2); return; } if (p) *(volatile uint16_t *)p = val; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(val & 0xFFu); p[1] = (uint8_t)((val >> 8) & 0xFFu);
}
static JANUS_NOINLINE void janus_ia64_mem_w32(janus_ia64_bus_t *bus, uint64_t addr, uint32_t val) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 4); return; } if (p) *(volatile uint32_t *)p = val; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(val & 0xFFu); p[1] = (uint8_t)((val >> 8) & 0xFFu);
    p[2] = (uint8_t)((val >> 16) & 0xFFu); p[3] = (uint8_t)((val >> 24) & 0xFFu);
}
static JANUS_NOINLINE void janus_ia64_mem_w64(janus_ia64_bus_t *bus, uint64_t addr, uint64_t val) {
    uint32_t fl = 0; uint8_t *p = janus_ia64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, val, 8); return; } if (p) *(volatile uint64_t *)p = val; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((val >> (i * 8)) & 0xFFu);
}

typedef struct janus_ia64_cpu janus_ia64_cpu_t;
typedef void (*janus_ia64_import_fn)(janus_ia64_cpu_t *c, uint32_t import_id);

struct janus_ia64_cpu {
    uint64_t r[32];       /* Static GRs r0..r31 (r0 == 0 always) */
    uint64_t rse[2048];   /* Register Stack Engine backing store for r32..r127 */
    uint32_t rse_base;
    uint32_t sof, sol, sor;
    uint64_t b[8];        /* Branch registers b0..b7 */
    uint64_t pr;          /* Predicate registers p0..p63 (bit 0 == 1 always) */
    uint64_t ar[128];     /* Application registers (ar64=pfs, ar65=lc, ar32=ccv) */
    double   fd[128];     /* FP registers (IEEE double view; f0=0.0, f1=1.0) */
    uint64_t fi[128];     /* FP registers (64-bit integer significand view for setf/getf/xma) */
    uint64_t ip;
    janus_ia64_bus_t *bus;
    janus_ia64_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint64_t ia64_r(const janus_ia64_cpu_t *c, int idx) {
    if (idx == 0) return 0ull;
    if (idx < 32) return c->r[idx];
    return c->rse[(c->rse_base + (uint32_t)(idx - 32)) & JANUS_IA64_RSE_MASK];
}
JANUS_INLINE void ia64_w(janus_ia64_cpu_t *c, int idx, uint64_t v) {
    if (idx == 0) return;
    if (idx < 32) { c->r[idx] = v; return; }
    c->rse[(c->rse_base + (uint32_t)(idx - 32)) & JANUS_IA64_RSE_MASK] = v;
}
JANUS_INLINE int ia64_p(const janus_ia64_cpu_t *c, int idx) {
    if (idx == 0) return 1;
    return (int)((c->pr >> (idx & 63)) & 1ull);
}
JANUS_INLINE void ia64_pw(janus_ia64_cpu_t *c, int idx, int v) {
    if (idx == 0) return;
    uint64_t bit = 1ull << (idx & 63);
    if (v) c->pr |= bit; else c->pr &= ~bit;
}
JANUS_INLINE double ia64_fd(const janus_ia64_cpu_t *c, int idx) {
    if (idx == 0) return 0.0;
    if (idx == 1) return 1.0;
    return c->fd[idx];
}
JANUS_INLINE uint64_t ia64_fi(const janus_ia64_cpu_t *c, int idx) {
    if (idx == 0) return 0ull;
    if (idx == 1) return 1ull;
    return c->fi[idx];
}
JANUS_INLINE void ia64_fw(janus_ia64_cpu_t *c, int idx, double d, uint64_t sig) {
    if (idx <= 1) return;
    c->fd[idx] = d;
    c->fi[idx] = sig;
}

static JANUS_NOINLINE void ia64_alloc(janus_ia64_cpu_t *c, int r1, uint32_t sof, uint32_t sol, uint32_t sor) {
    uint64_t pfs = c->ar[64];
    c->sof = sof; c->sol = sol; c->sor = sor;
    ia64_w(c, r1, pfs);
}
static JANUS_NOINLINE void ia64_call_push(janus_ia64_cpu_t *c, int b1, uint64_t ret_va) {
    c->b[b1 & 7] = ret_va;
    c->ar[64] = (uint64_t)(c->sof & 0x7Fu) | ((uint64_t)(c->sol & 0x7Fu) << 7) | ((uint64_t)(c->sor & 0xFu) << 14);
    c->rse_base = (c->rse_base + c->sol) & JANUS_IA64_RSE_MASK;
    c->sof = (c->sof >= c->sol) ? (c->sof - c->sol) : 0u;
    c->sol = 0u;
}
static JANUS_NOINLINE void ia64_ret_pop(janus_ia64_cpu_t *c, int b2) {
    uint64_t pfm = c->ar[64];
    uint32_t prev_sof = (uint32_t)(pfm & 0x7Fu);
    uint32_t prev_sol = (uint32_t)((pfm >> 7) & 0x7Fu);
    uint32_t prev_sor = (uint32_t)((pfm >> 14) & 0xFu);
    c->rse_base = (c->rse_base - prev_sol) & JANUS_IA64_RSE_MASK;
    c->sof = prev_sof; c->sol = prev_sol; c->sor = prev_sor;
    c->ip = c->b[b2 & 7];
}
static JANUS_NOINLINE uint64_t ia64_mux1(uint64_t v, uint32_t mbtype4) {
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    uint8_t o[8];
    if (mbtype4 == 0xBu) { /* @rev: byte-reverse (bswap64) */
        for (int i = 0; i < 8; ++i) o[i] = b[7 - i];
    } else if (mbtype4 == 0x0u) { /* @brcst: broadcast byte 0 */
        for (int i = 0; i < 8; ++i) o[i] = b[0];
    } else if (mbtype4 == 0x8u) { /* @mix */
        o[0]=b[0]; o[1]=b[4]; o[2]=b[2]; o[3]=b[6]; o[4]=b[1]; o[5]=b[5]; o[6]=b[3]; o[7]=b[7];
    } else if (mbtype4 == 0x9u) { /* @shuf */
        o[0]=b[0]; o[1]=b[4]; o[2]=b[1]; o[3]=b[5]; o[4]=b[2]; o[5]=b[6]; o[6]=b[3]; o[7]=b[7];
    } else if (mbtype4 == 0xAu) { /* @alt */
        o[0]=b[0]; o[1]=b[2]; o[2]=b[4]; o[3]=b[6]; o[4]=b[1]; o[5]=b[3]; o[6]=b[5]; o[7]=b[7];
    } else {
        return v;
    }
    uint64_t r = 0;
    for (int i = 0; i < 8; ++i) r |= ((uint64_t)o[i] << (i * 8));
    return r;
}
static JANUS_NOINLINE uint64_t ia64_mux2(uint64_t v, uint32_t mhtype8) {
    uint16_t h[4];
    for (int i = 0; i < 4; ++i) h[i] = (uint16_t)((v >> (i * 16)) & 0xFFFFu);
    uint64_t r = 0;
    for (int i = 0; i < 4; ++i) r |= ((uint64_t)h[(mhtype8 >> (i * 2)) & 3u] << (i * 16));
    return r;
}
#endif /* JANUS_NEED_IA64_RUNTIME */

#ifdef JANUS_NEED_ARM64_RUNTIME
/* ============================================================================
 * Windows ARM64 (AArch64) 64-bit Runtime (stack-allocated, SMP/IRQL-safe)
 * ============================================================================ */
#define JANUS_ARM64_IMPORT_BASE  0xFFFF000000000000ull
#define JANUS_ARM64_IMPORT_MASK  0xFFFFFFFF00000000ull
#define JANUS_ARM64_RET_SENTINEL 0xFFFFDEADDEAD0000ull

#define A64_FLAG_N 0x80000000u
#define A64_FLAG_Z 0x40000000u
#define A64_FLAG_C 0x20000000u
#define A64_FLAG_V 0x10000000u

typedef struct janus_arm64_mem_region {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_arm64_mem_region_t;

typedef struct janus_arm64_bus janus_arm64_bus_t;
typedef uint32_t (*janus_arm64_port_in_fn)(janus_arm64_bus_t *bus, uint16_t port, int width);
typedef void     (*janus_arm64_port_out_fn)(janus_arm64_bus_t *bus, uint16_t port, uint32_t val, int width);
typedef uint64_t (*janus_arm64_mmio_r_fn)(janus_arm64_bus_t *bus, uint64_t addr, int width);
typedef void     (*janus_arm64_mmio_w_fn)(janus_arm64_bus_t *bus, uint64_t addr, uint64_t val, int width);

struct janus_arm64_bus {
    janus_arm64_mem_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_arm64_port_in_fn  port_in;
    janus_arm64_port_out_fn port_out;
    janus_arm64_mmio_r_fn   mmio_read;
    janus_arm64_mmio_w_fn   mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint64_t last_fault_addr;
    uint32_t trap_count;
    uint64_t last_trap_target;
    janus_monitor_t monitor;
    /* Set before execution when multiple buses alias the same host RAM.
     * All participating buses must use one zero-initialized monitor. */
    janus_monitor_t *shared_monitor;
};
JANUS_INLINE janus_monitor_t *janus_arm64_monitor(janus_arm64_bus_t *bus) {
    return bus->shared_monitor ? bus->shared_monitor : &bus->monitor;
}

static inline int janus_arm64_bus_map(janus_arm64_bus_t *bus, uint64_t base, uint64_t size,
                                      uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_arm64_mem_region_t *r = &bus->regions[bus->region_count++];
    r->base = base; r->size = size; r->host = host; r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_arm64_bus_translate(janus_arm64_bus_t *bus, uint64_t addr,
                                                         uint64_t len, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_arm64_mem_region_t *r = &bus->regions[i];
        uint64_t off = addr - r->base;
        if (addr >= r->base && off < r->size && len <= r->size - off) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + off) : (uint8_t *)0;
        }
    }
    bus->fault_count++;
    bus->last_fault_addr = addr;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}

static JANUS_NOINLINE uint8_t janus_arm64_mem_r8(janus_arm64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1);
        return p ? *(volatile uint8_t *)p : 0;
    }
    return (uint8_t)janus_mon_read(janus_arm64_monitor(bus), p, 1);
}
static JANUS_NOINLINE uint16_t janus_arm64_mem_r16(janus_arm64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2);
        return p ? *(volatile uint16_t *)p : 0;
    }
    return (uint16_t)janus_mon_read(janus_arm64_monitor(bus), p, 2);
}
static JANUS_NOINLINE uint32_t janus_arm64_mem_r32(janus_arm64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return (uint32_t)bus->mmio_read(bus, addr, 4);
        return p ? *(volatile uint32_t *)p : 0;
    }
    return (uint32_t)janus_mon_read(janus_arm64_monitor(bus), p, 4);
}
static JANUS_NOINLINE uint64_t janus_arm64_mem_r64(janus_arm64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_read) return bus->mmio_read(bus, addr, 8);
        return p ? *(volatile uint64_t *)p : 0;
    }
    return (uint64_t)janus_mon_read(janus_arm64_monitor(bus), p, 8);
}
static JANUS_NOINLINE void janus_arm64_mem_w8(janus_arm64_bus_t *bus, uint64_t addr, uint8_t v) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 1); return; }
        if (p) *(volatile uint8_t *)p = v;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_arm64_monitor(bus), p, 1);
    *p = v;
    janus_mon_unlock(janus_arm64_monitor(bus));
}
static JANUS_NOINLINE void janus_arm64_mem_w16(janus_arm64_bus_t *bus, uint64_t addr, uint16_t v) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 2); return; }
        if (p) *(volatile uint16_t *)p = v;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_arm64_monitor(bus), p, 2);
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    janus_mon_unlock(janus_arm64_monitor(bus));
}
static JANUS_NOINLINE void janus_arm64_mem_w32(janus_arm64_bus_t *bus, uint64_t addr, uint32_t v) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 4); return; }
        if (p) *(volatile uint32_t *)p = v;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_arm64_monitor(bus), p, 4);
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    janus_mon_unlock(janus_arm64_monitor(bus));
}
static JANUS_NOINLINE void janus_arm64_mem_w64(janus_arm64_bus_t *bus, uint64_t addr, uint64_t v) {
    uint32_t fl = 0; uint8_t *p = janus_arm64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) {
        if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 8); return; }
        if (p) *(volatile uint64_t *)p = v;
        return;
    }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_arm64_monitor(bus), p, 8);
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (i * 8));
    janus_mon_unlock(janus_arm64_monitor(bus));
}

typedef struct janus_arm64_cpu janus_arm64_cpu_t;
typedef void (*janus_arm64_import_fn)(janus_arm64_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_arm64_cpu {
    uint64_t x[31];       /* x0..x30 (x29=FP, x30=LR) */
    uint64_t sp;          /* Stack pointer SP */
    uint64_t pc;          /* Program counter */
    uint32_t nzcv;        /* PSTATE NZCV in bits 31..28 */
    uint32_t fpcr;        /* Floating-point Control Register (FPCR) */
    uint32_t fpsr;        /* Floating-point Status Register (FPSR) */
    uint64_t v_lo[32];    /* SIMD/FP V0..V31 low 64 bits */
    uint64_t v_hi[32];    /* SIMD/FP V0..V31 high 64 bits */
    uint64_t tpidr;       /* Thread/PCR register */
    janus_arm64_bus_t *bus;
    janus_arm64_import_fn on_import;
    int halted;
    uint64_t block_count;
    uint64_t reservation;
};
/* Baseline A64 scalar binary32/binary64, non-trapping. No host FP state,
 * implicit compiler rounding, libm or compiler-supplied 128-bit arithmetic.
 * p is the stored fraction width (23 or 52). Keep three GRS bits. */
static inline uint64_t janus_fp_jam(uint64_t v, unsigned n) {
    if (!n) return v;
    return n < 64 ? (v >> n) | ((v << (64-n)) != 0) : (v != 0);
}
static inline int janus_fp_up(unsigned rm, int neg, unsigned tail, unsigned odd) {
    if (!tail) return 0;
    if (rm == 0) return tail > 4 || (tail == 4 && odd);
    if (rm == 4) return tail >= 4;
    return rm == (neg ? 2u : 1u);
}
static inline uint64_t janus_fp_input(janus_arm64_cpu_t *c, uint64_t a, unsigned p) {
    uint64_t sign = 1ull << (p == 23 ? 31 : 63);
    a &= sign | (sign-1);
    if ((c->fpcr & (1u<<24)) && (a & (sign-1)) && (a & (sign-1)) < (1ull<<p)) {
        c->fpsr |= 128u;
        return a & sign;
    }
    return a;
}
static inline uint64_t janus_fp_nan(janus_arm64_cpu_t *c, uint64_t a, uint64_t b, unsigned p) {
    uint64_t q = 1ull<<(p-1), inf = (p == 23 ? 255ull : 2047ull)<<p;
    uint64_t mask = inf | (2*q-1);
    int sa = (a&mask) > inf && !(a&q), sb = (b&mask) > inf && !(b&q);
    if (sa || sb) c->fpsr |= 1;
    if (c->fpcr & (1u<<25)) return inf | q;
    return q | (sa || (!sb && (a&mask) > inf) ? a : b);
}
static inline uint64_t janus_arm64_frint(janus_arm64_cpu_t *c, uint64_t a, unsigned p, unsigned op) {
    unsigned bias = p == 23 ? 127 : 1023;
    uint64_t one = (uint64_t)bias<<p, inf = (2*one) | (1ull<<p);
    uint64_t sign = inf + (1ull<<p);
    a = janus_fp_input(c,a,p);
    uint64_t mag = a & (sign-1);
    if (mag > inf) return janus_fp_nan(c,a,0,p);
    int e = (int)(mag>>p) - (int)bias;
    if (!mag || e >= (int)p) return a;
    unsigned rm = op >= 14 ? ((c->fpcr >> 22) & 3u) : op-8;
    uint64_t unit = e < 0 ? one : 1ull<<(p-e);
    uint64_t rem = e < 0 ? mag : mag & (unit-1);
    if (!rem) return a;
    if (op == 14) c->fpsr |= 16;
    uint64_t half = e < 0 ? one-(1ull<<p) : unit>>1;
    unsigned tail = rem < half ? 1 : rem == half ? 4 : 5;
    return (a-rem) + (janus_fp_up(rm, !!(a&sign), tail, e >= 0 && (mag&unit)) ? unit : 0);
}
/* Return (a*b) >> n with a sticky low bit. Both operands have at most 53 bits. */
static inline uint64_t janus_fp_product(uint64_t a, uint64_t b, unsigned n) {
    uint64_t cross = (a>>32)*(uint32_t)b + (b>>32)*(uint32_t)a;
    uint64_t base = (uint64_t)(uint32_t)a*(uint32_t)b;
    uint64_t lo = base + (cross<<32);
    uint64_t hi = (a>>32)*(b>>32) + (cross>>32) + (lo<base);
    return (hi<<(64-n)) | janus_fp_jam(lo,n);
}
static inline uint64_t janus_arm64_binary(janus_arm64_cpu_t *c, uint64_t a, uint64_t b,
                                          unsigned p, unsigned op) {
    int bias = p == 23 ? 127 : 1023;
    uint64_t bit = 1ull<<p, inf = (uint64_t)(2*bias+1)<<p, sign = inf+bit;
    unsigned rm = (c->fpcr>>22)&3;
    a = janus_fp_input(c,a,p); b = janus_fp_input(c,b,p);
    uint64_t x = a & (sign-1), y = b & (sign-1);
    if (x>inf || y>inf) return janus_fp_nan(c,a,b,p);
    if (op == 3) b ^= sign;
    uint64_t s = (a^b)&sign;
    if ((op==0 && ((!x && y==inf) || (!y && x==inf))) ||
        (op==1 && x==y && (x==0 || x==inf)) ||
        (op>=2 && x==inf && y==inf && s)) {
        c->fpsr |= 1;
        return inf|(bit>>1);
    }
    if (op==0) {
        if (x==inf || y==inf) return s|inf;
        if (!x || !y) return s;
    } else if (op==1) {
        if (x==inf) return s|inf;
        if (y==inf) return s;
        if (!y) { c->fpsr |= 2; return s|inf; }
        if (!x) return s;
    } else {
        if (x==inf) return a;
        if (y==inf) return b;
        if (s && x==y) return rm==2 ? sign : 0;
        if (!x) return b;
        if (!y) return a;
        if (x<y) { uint64_t t=x; x=y; y=t; a=b; }
    }
    int ex = (int)(x>>p)-bias, ey = (int)(y>>p)-bias;
    if (x>=bit) x=(x&(bit-1))|bit;
    else { ++ex; while (x<bit) { x<<=1; --ex; } }
    if (y>=bit) y=(y&(bit-1))|bit;
    else { ++ey; while (y<bit) { y<<=1; --ey; } }
    uint64_t z;
    int e;
    if (op==0) {
        e=ex+ey; z=janus_fp_product(x,y,p-3);
    } else if (op==1) {
        e=ex-ey;
        if (x<y) { x<<=1; --e; }
        z=0;
        for (unsigned i=0; i<p+4; ++i) {
            z<<=1;
            if (x>=y) { x-=y; z|=1; }
            x<<=1;
        }
        z |= x!=0;
    } else {
        e=ex;
        uint64_t small = janus_fp_jam(y<<3,(unsigned)(ex-ey));
        z = s ? (x<<3)-small : (x<<3)+small;
        s = a&sign;
        while (z<(bit<<3)) { z<<=1; --e; }
    }
    if (z>=(bit<<4)) { z=janus_fp_jam(z,1); ++e; }
    if (e<1-bias) {
        if (c->fpcr & (1u<<24)) { c->fpsr |= 8; return s; }
        z=janus_fp_jam(z,(unsigned)(1-bias-e));
        e=1-bias;
        if (z&7) c->fpsr |= 8;
    }
    if (z&7) c->fpsr |= 16;
    z=(z>>3)+janus_fp_up(rm,!!s,(unsigned)(z&7),(unsigned)((z>>3)&1));
    if (z>=2*bit) { z>>=1; ++e; }
    if (e>bias) {
        c->fpsr |= 20;
        return s | (rm==0 || rm==(s?2u:1u) ? inf : inf-1);
    }
    return s | (((uint64_t)(e+bias-1)<<p)+z);
}

JANUS_INLINE uint8_t *janus_arm64_atomic_ptr(janus_arm64_cpu_t *c, uint64_t addr, unsigned n,
                                          int store) {
    uint32_t flags = 0;
    uint8_t *p = janus_arm64_bus_translate(c->bus, addr, n, &flags);
    if (!p || (addr & (n-1u)) || (flags & JANUS_MEM_MMIO) || (store && (flags & JANUS_MEM_RO))) {
        c->reservation = 0;
        c->halted = 1;
        c->bus->trap_count++;
        c->bus->last_trap_target = addr;
        return 0;
    }
    return p;
}
JANUS_INLINE uint64_t janus_arm64_rmw(janus_arm64_cpu_t *c, uint64_t addr, unsigned n,
                                 janus_rmw_op_t op, uint64_t v, uint64_t expected) {
    uint8_t *p = janus_arm64_atomic_ptr(c, addr, n, 1);
    return p ? janus_mon_rmw(janus_arm64_monitor(c->bus), p, n, op, v, expected) : 0;
}
JANUS_INLINE uint64_t janus_arm64_exclusive(janus_arm64_cpu_t *c, uint64_t addr, unsigned n,
                                          int store, uint64_t value) {
    uint8_t *p = janus_arm64_atomic_ptr(c, addr, n, store);
    if (!p) return 1;
    return janus_mon_access(janus_arm64_monitor(c->bus), c, &c->reservation, p, n, store, value);
}


JANUS_INLINE uint64_t a64_r(const janus_arm64_cpu_t *c, int idx) {
    return (idx == 31) ? 0ull : c->x[idx];
}
JANUS_INLINE void a64_w(janus_arm64_cpu_t *c, int idx, uint64_t v) {
    if (idx != 31) c->x[idx] = v;
}
JANUS_INLINE uint32_t a64_r32(const janus_arm64_cpu_t *c, int idx) {
    return (idx == 31) ? 0u : (uint32_t)c->x[idx];
}
JANUS_INLINE void a64_w32(janus_arm64_cpu_t *c, int idx, uint32_t v) {
    if (idx != 31) c->x[idx] = (uint64_t)v;
}
JANUS_INLINE uint64_t a64_add64_flags(janus_arm64_cpu_t *c, uint64_t a, uint64_t b, uint32_t cin) {
    uint64_t s1 = a + b;
    uint64_t res = s1 + (uint64_t)(cin & 1u);
    uint32_t carry = (s1 < a) || (res < s1);
    uint32_t ovf = (((~(a ^ b)) & (a ^ res)) >> 63) & 1u;
    uint32_t f = 0u;
    if (res >> 63) f |= A64_FLAG_N;
    if (res == 0ull) f |= A64_FLAG_Z;
    if (carry) f |= A64_FLAG_C;
    if (ovf) f |= A64_FLAG_V;
    c->nzcv = f;
    return res;
}
JANUS_INLINE uint32_t a64_add32_flags(janus_arm64_cpu_t *c, uint32_t a, uint32_t b, uint32_t cin) {
    uint64_t sum = (uint64_t)a + (uint64_t)b + (uint64_t)(cin & 1u);
    uint32_t res = (uint32_t)sum;
    uint32_t carry = (uint32_t)(sum >> 32) & 1u;
    uint32_t ovf = (((~(a ^ b)) & (a ^ res)) >> 31) & 1u;
    uint32_t f = 0u;
    if (res >> 31) f |= A64_FLAG_N;
    if (res == 0u) f |= A64_FLAG_Z;
    if (carry) f |= A64_FLAG_C;
    if (ovf) f |= A64_FLAG_V;
    c->nzcv = f;
    return res;
}
JANUS_INLINE uint64_t a64_sub64_flags(janus_arm64_cpu_t *c, uint64_t a, uint64_t b) {
    return a64_add64_flags(c, a, ~b, 1u);
}
JANUS_INLINE uint32_t a64_sub32_flags(janus_arm64_cpu_t *c, uint32_t a, uint32_t b) {
    return a64_add32_flags(c, a, ~b, 1u);
}
JANUS_INLINE uint64_t a64_sbc64_flags(janus_arm64_cpu_t *c, uint64_t a, uint64_t b) {
    return a64_add64_flags(c, a, ~b, (c->nzcv & A64_FLAG_C) ? 1u : 0u);
}
JANUS_INLINE uint32_t a64_sbc32_flags(janus_arm64_cpu_t *c, uint32_t a, uint32_t b) {
    return a64_add32_flags(c, a, ~b, (c->nzcv & A64_FLAG_C) ? 1u : 0u);
}
JANUS_INLINE uint64_t a64_logic64_flags(janus_arm64_cpu_t *c, uint64_t res) {
    uint32_t f = 0u;
    if (res >> 63) f |= A64_FLAG_N;
    if (res == 0ull) f |= A64_FLAG_Z;
    c->nzcv = f;
    return res;
}
JANUS_INLINE uint32_t a64_logic32_flags(janus_arm64_cpu_t *c, uint32_t res) {
    uint32_t f = 0u;
    if (res >> 31) f |= A64_FLAG_N;
    if (res == 0u) f |= A64_FLAG_Z;
    c->nzcv = f;
    return res;
}
JANUS_INLINE int a64_cond(const janus_arm64_cpu_t *c, int cc) {
    int n = (c->nzcv & A64_FLAG_N) != 0;
    int z = (c->nzcv & A64_FLAG_Z) != 0;
    int cf = (c->nzcv & A64_FLAG_C) != 0;
    int v = (c->nzcv & A64_FLAG_V) != 0;
    int r = 0;
    switch (cc & 0xE) {
        case 0x0: r = z; break;                 /* EQ / NE */
        case 0x2: r = cf; break;                /* CS(HS) / CC(LO) */
        case 0x4: r = n; break;                 /* MI / PL */
        case 0x6: r = v; break;                 /* VS / VC */
        case 0x8: r = cf && !z; break;          /* HI / LS */
        case 0xA: r = (n == v); break;          /* GE / LT */
        case 0xC: r = !z && (n == v); break;    /* GT / LE */
        default:  r = 1; break;                 /* AL / NV */
    }
    return ((cc & 1) && (cc < 14)) ? !r : r;
}
JANUS_INLINE uint64_t a64_ror64(uint64_t v, uint32_t sh) {
    sh &= 63u; return sh ? ((v >> sh) | (v << (64u - sh))) : v;
}
JANUS_INLINE uint32_t a64_ror32(uint32_t v, uint32_t sh) {
    sh &= 31u; return sh ? ((v >> sh) | (v << (32u - sh))) : v;
}
JANUS_INLINE uint64_t a64_asr64(uint64_t v, uint32_t sh) {
    sh &= 63u;
    if (sh == 0u) return v;
    return ((v >> 63) != 0) ? ((v >> sh) | (~0ull << (64u - sh))) : (v >> sh);
}
JANUS_INLINE uint32_t a64_asr32(uint32_t v, uint32_t sh) {
    sh &= 31u;
    if (sh == 0u) return v;
    return ((v >> 31) != 0) ? ((v >> sh) | (~0u << (32u - sh))) : (v >> sh);
}
JANUS_INLINE uint64_t a64_clz64(uint64_t v) {
    if (v == 0ull) return 64ull;
    uint64_t n = 0; while ((v & (1ull << 63)) == 0) { n++; v <<= 1; } return n;
}
JANUS_INLINE uint32_t a64_clz32(uint32_t v) {
    if (v == 0u) return 32u;
    uint32_t n = 0; while ((v & (1u << 31)) == 0) { n++; v <<= 1; } return n;
}
JANUS_INLINE uint64_t a64_rbit64(uint64_t v) {
    uint64_t r = 0; for (int i = 0; i < 64; ++i) if ((v >> i) & 1ull) r |= (1ull << (63 - i)); return r;
}
JANUS_INLINE uint32_t a64_rbit32(uint32_t v) {
    uint32_t r = 0; for (int i = 0; i < 32; ++i) if ((v >> i) & 1u) r |= (1u << (31 - i)); return r;
}
JANUS_INLINE uint64_t a64_rev64(uint64_t v) {
    uint64_t r = 0; for (int i = 0; i < 8; ++i) r |= ((v >> (i * 8)) & 0xFFull) << ((7 - i) * 8); return r;
}
JANUS_INLINE uint32_t a64_rev32(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}
JANUS_INLINE uint64_t a64_rev16_64(uint64_t v) {
    uint64_t r = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t h = (v >> (i * 16)) & 0xFFFFull;
        r |= (((h & 0xFFull) << 8) | ((h >> 8) & 0xFFull)) << (i * 16);
    }
    return r;
}
JANUS_INLINE uint64_t a64_udiv64(uint64_t a, uint64_t b) { return b ? (a / b) : 0ull; }
JANUS_INLINE uint64_t a64_sdiv64(uint64_t a, uint64_t b) {
    if (b == 0ull) return 0ull;
    if ((int64_t)a == INT64_MIN && (int64_t)b == -1) return (uint64_t)INT64_MIN;
    return (uint64_t)((int64_t)a / (int64_t)b);
}
JANUS_INLINE uint32_t a64_udiv32(uint32_t a, uint32_t b) { return b ? (a / b) : 0u; }
JANUS_INLINE uint32_t a64_sdiv32(uint32_t a, uint32_t b) {
    if (b == 0u) return 0u;
    if ((int32_t)a == INT32_MIN && (int32_t)b == -1) return (uint32_t)INT32_MIN;
    return (uint32_t)((int32_t)a / (int32_t)b);
}
JANUS_INLINE uint64_t a64_umulh(uint64_t a, uint64_t b) {
#ifdef __SIZEOF_INT128__
    return (uint64_t)(((__uint128_t)a * (__uint128_t)b) >> 64);
#else
    uint64_t al = (uint32_t)a, ah = a >> 32;
    uint64_t bl = (uint32_t)b, bh = b >> 32;
    uint64_t p0 = al * bl;
    uint64_t p1 = al * bh;
    uint64_t p2 = ah * bl;
    uint64_t p3 = ah * bh;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    return p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
#endif
}
JANUS_INLINE uint64_t a64_smulh(uint64_t a, uint64_t b) {
#ifdef __SIZEOF_INT128__
    return (uint64_t)(((__int128_t)(int64_t)a * (__int128_t)(int64_t)b) >> 64);
#else
    uint64_t hi = a64_umulh(a, b);
    if ((int64_t)a < 0) hi -= b;
    if ((int64_t)b < 0) hi -= a;
    return hi;
#endif
}
#endif /* JANUS_NEED_ARM64_RUNTIME */

#ifdef JANUS_NEED_ARM32_RUNTIME
/* ============================================================================
 * Windows RT ARM32 (Thumb-2) 32-bit Runtime (stack-allocated, SMP/IRQL-safe)
 * ============================================================================ */
#define A32_FLAG_N 0x80000000u
#define A32_FLAG_Z 0x40000000u
#define A32_FLAG_C 0x20000000u
#define A32_FLAG_V 0x10000000u

typedef struct janus_arm32_cpu janus_arm32_cpu_t;
typedef void (*janus_arm32_import_fn)(janus_arm32_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_arm32_cpu {
    uint32_t r[16];       /* r0..r12, r13=SP, r14=LR, r15=PC */
    uint32_t nzcv;        /* APSR NZCV in bits 31..28 */
    janus_bus_t *bus;
    janus_arm32_import_fn on_import;
    int halted;
    uint64_t block_count;
    uint64_t reservation;
};
JANUS_INLINE uint64_t janus_arm32_exclusive(janus_arm32_cpu_t *c, uint64_t addr, unsigned n,
                                          int store, uint64_t value) {
    uint32_t flags = 0;
    uint8_t *p = janus_bus_translate(c->bus, addr, n, &flags);
    if (!p || (addr & (n-1u)) || (flags & JANUS_MEM_MMIO) || (store && (flags & JANUS_MEM_RO))) {
        c->reservation = 0;
        c->halted = 1;
        c->bus->trap_count++;
        c->bus->last_trap_target = addr;
        return 1;
    }
    return janus_mon_access(&c->bus->monitor, c, &c->reservation, p, n, store, value);
}


JANUS_INLINE uint32_t a32_add_flags(janus_arm32_cpu_t *c, uint32_t a, uint32_t b, uint32_t cin) {
    uint64_t sum = (uint64_t)a + (uint64_t)b + (uint64_t)(cin & 1u);
    uint32_t res = (uint32_t)sum;
    uint32_t carry = (uint32_t)(sum >> 32) & 1u;
    uint32_t ovf = (((~(a ^ b)) & (a ^ res)) >> 31) & 1u;
    uint32_t f = 0u;
    if (res >> 31) f |= A32_FLAG_N;
    if (res == 0u) f |= A32_FLAG_Z;
    if (carry) f |= A32_FLAG_C;
    if (ovf) f |= A32_FLAG_V;
    c->nzcv = f;
    return res;
}
JANUS_INLINE uint32_t a32_sub_flags(janus_arm32_cpu_t *c, uint32_t a, uint32_t b) {
    return a32_add_flags(c, a, ~b, 1u);
}
JANUS_INLINE uint32_t a32_sbc_flags(janus_arm32_cpu_t *c, uint32_t a, uint32_t b) {
    return a32_add_flags(c, a, ~b, (c->nzcv & A32_FLAG_C) ? 1u : 0u);
}
JANUS_INLINE uint32_t a32_logic_flags(janus_arm32_cpu_t *c, uint32_t res, int set_c, uint32_t cout) {
    uint32_t f = c->nzcv & (A32_FLAG_C | A32_FLAG_V);
    if (res >> 31) f |= A32_FLAG_N;
    if (res == 0u) f |= A32_FLAG_Z;
    if (set_c) f = (f & ~A32_FLAG_C) | (cout ? A32_FLAG_C : 0u);
    c->nzcv = f;
    return res;
}
JANUS_INLINE int a32_cond(const janus_arm32_cpu_t *c, int cc) {
    int n = (c->nzcv & A32_FLAG_N) != 0;
    int z = (c->nzcv & A32_FLAG_Z) != 0;
    int cf = (c->nzcv & A32_FLAG_C) != 0;
    int v = (c->nzcv & A32_FLAG_V) != 0;
    int r = 0;
    switch (cc & 0xE) {
        case 0x0: r = z; break;
        case 0x2: r = cf; break;
        case 0x4: r = n; break;
        case 0x6: r = v; break;
        case 0x8: r = cf && !z; break;
        case 0xA: r = (n == v); break;
        case 0xC: r = !z && (n == v); break;
        default:  r = 1; break;
    }
    return ((cc & 1) && (cc < 14)) ? !r : r;
}
JANUS_INLINE uint32_t a32_lsl(uint32_t v, uint32_t sh, uint32_t *cout) {
    if (sh == 0u) return v;
    if (sh < 32u) { if (cout) *cout = (v >> (32u - sh)) & 1u; return v << sh; }
    if (sh == 32u) { if (cout) *cout = v & 1u; return 0u; }
    if (cout) *cout = 0u; return 0u;
}
JANUS_INLINE uint32_t a32_lsr(uint32_t v, uint32_t sh, uint32_t *cout) {
    if (sh == 0u) return v;
    if (sh < 32u) { if (cout) *cout = (v >> (sh - 1u)) & 1u; return v >> sh; }
    if (sh == 32u) { if (cout) *cout = (v >> 31) & 1u; return 0u; }
    if (cout) *cout = 0u; return 0u;
}
JANUS_INLINE uint32_t a32_asr(uint32_t v, uint32_t sh, uint32_t *cout) {
    if (sh == 0u) return v;
    if (sh < 32u) {
        if (cout) *cout = (v >> (sh - 1u)) & 1u;
        return ((v >> 31) != 0) ? ((v >> sh) | (~0u << (32u - sh))) : (v >> sh);
    }
    uint32_t s = (v >> 31) & 1u;
    if (cout) *cout = s;
    return s ? 0xFFFFFFFFu : 0u;
}
JANUS_INLINE uint32_t a32_ror(uint32_t v, uint32_t sh, uint32_t *cout) {
    if (sh == 0u) return v;
    uint32_t m = sh & 31u;
    uint32_t res = m ? ((v >> m) | (v << (32u - m))) : v;
    if (cout) *cout = (res >> 31) & 1u;
    return res;
}
JANUS_INLINE uint32_t a32_clz(uint32_t v) {
    if (v == 0u) return 32u;
    uint32_t n = 0; while ((v & 0x80000000u) == 0) { n++; v <<= 1; } return n;
}
JANUS_INLINE uint32_t a32_rbit(uint32_t v) {
    uint32_t r = 0; for (int i = 0; i < 32; ++i) if ((v >> i) & 1u) r |= (1u << (31 - i)); return r;
}
JANUS_INLINE uint32_t a32_rev(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}
JANUS_INLINE uint32_t a32_rev16(uint32_t v) {
    return ((v & 0x00FF00FFu) << 8) | ((v >> 8) & 0x00FF00FFu);
}
JANUS_INLINE uint32_t a32_udiv(uint32_t a, uint32_t b) { return b ? (a / b) : 0u; }
JANUS_INLINE uint32_t a32_sdiv(uint32_t a, uint32_t b) {
    if (b == 0u) return 0u;
    if ((int32_t)a == INT32_MIN && (int32_t)b == -1) return (uint32_t)INT32_MIN;
    return (uint32_t)((int32_t)a / (int32_t)b);
}
#endif /* JANUS_NEED_ARM32_RUNTIME */

#ifdef JANUS_NEED_X86_16_RUNTIME
/* ============================================================================
 * Windows 3.1 16-bit x86 NE Runtime (segmented CS/DS/ES/SS, SMP/IRQL-safe)
 * ============================================================================ */
#define X16_AX 0
#define X16_CX 1
#define X16_DX 2
#define X16_BX 3
#define X16_SP 4
#define X16_BP 5
#define X16_SI 6
#define X16_DI 7

#define X16_ES 0
#define X16_CS 1
#define X16_SS 2
#define X16_DS 3

#define JANUS_X16_MAX_SEGS 64

typedef struct janus_x86_16_cpu janus_x86_16_cpu_t;
typedef void (*janus_x86_16_import_fn)(janus_x86_16_cpu_t *cpu, uint32_t import_index, const char *name);
typedef void (*janus_x86_16_int_fn)(janus_x86_16_cpu_t *cpu, uint8_t int_num);

struct janus_x86_16_cpu {
    uint16_t r[8];                       /* AX, CX, DX, BX, SP, BP, SI, DI */
    uint16_t seg[4];                     /* ES, CS, SS, DS */
    uint16_t ip;
    uint16_t flags;                      /* 16-bit FLAGS (X86_CF/PF/AF/ZF/SF/DF/OF) */
    uint32_t seg_base[JANUS_X16_MAX_SEGS]; /* NE protected-mode selector -> flat linear base */
    janus_bus_t *bus;
    janus_x86_16_import_fn on_import;
    janus_x86_16_int_fn on_int;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint32_t x16_lin(const janus_x86_16_cpu_t *c, uint16_t sel, uint16_t off) {
    if (sel < JANUS_X16_MAX_SEGS && c->seg_base[sel] != 0u) {
        return c->seg_base[sel] + (uint32_t)off;
    }
    return ((uint32_t)sel << 4) + (uint32_t)off;
}
JANUS_INLINE uint8_t x16_r8l(const janus_x86_16_cpu_t *c, int idx) { return (uint8_t)(c->r[idx] & 0xFFu); }
JANUS_INLINE uint8_t x16_r8h(const janus_x86_16_cpu_t *c, int idx) { return (uint8_t)((c->r[idx] >> 8) & 0xFFu); }
JANUS_INLINE void x16_w8l(janus_x86_16_cpu_t *c, int idx, uint8_t v) { c->r[idx] = (uint16_t)((c->r[idx] & 0xFF00u) | v); }
JANUS_INLINE void x16_w8h(janus_x86_16_cpu_t *c, int idx, uint8_t v) { c->r[idx] = (uint16_t)((c->r[idx] & 0x00FFu) | ((uint16_t)v << 8)); }

JANUS_INLINE uint16_t x16_szp(uint16_t val, int bits) {
    uint16_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    uint16_t sign = (bits == 8) ? 0x80u : 0x8000u;
    uint16_t v = val & mask;
    uint16_t f = 0u;
    if (v == 0u) f |= X86_ZF;
    if (v & sign) f |= X86_SF;
    if (x86_parity((uint8_t)v)) f |= X86_PF;
    return f;
}
JANUS_INLINE uint16_t x16_add_flags(janus_x86_16_cpu_t *c, uint16_t a, uint16_t b, uint16_t cin, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    uint32_t sign = (bits == 8) ? 0x80u : 0x8000u;
    uint32_t ua = a & mask, ub = b & mask, uc = cin & 1u;
    uint32_t sum = ua + ub + uc;
    uint16_t res = (uint16_t)(sum & mask);
    uint16_t fl = x16_szp(res, bits);
    if (sum > mask) fl |= X86_CF;
    if (((ua ^ ub ^ res) & 0x10u) != 0) fl |= X86_AF;
    if (((~(ua ^ ub)) & (ua ^ res) & sign) != 0) fl |= X86_OF;
    c->flags = (uint16_t)((c->flags & ~X86_ARITH_MASK) | fl);
    return res;
}
JANUS_INLINE uint16_t x16_sub_flags(janus_x86_16_cpu_t *c, uint16_t a, uint16_t b, uint16_t cin, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    uint32_t sign = (bits == 8) ? 0x80u : 0x8000u;
    uint32_t ua = a & mask, ub = b & mask, uc = cin & 1u;
    uint32_t diff = (ua - ub - uc) & mask;
    uint16_t res = (uint16_t)diff;
    uint16_t fl = x16_szp(res, bits);
    if (ua < ub + uc) fl |= X86_CF;
    if (((ua ^ ub ^ res) & 0x10u) != 0) fl |= X86_AF;
    if (((ua ^ ub) & (ua ^ res) & sign) != 0) fl |= X86_OF;
    c->flags = (uint16_t)((c->flags & ~X86_ARITH_MASK) | fl);
    return res;
}
JANUS_INLINE uint16_t x16_inc_flags(janus_x86_16_cpu_t *c, uint16_t a, int bits) {
    uint16_t saved_cf = c->flags & X86_CF;
    uint16_t res = x16_add_flags(c, a, 1u, 0u, bits);
    c->flags = (uint16_t)((c->flags & ~X86_CF) | saved_cf);
    return res;
}
JANUS_INLINE uint16_t x16_dec_flags(janus_x86_16_cpu_t *c, uint16_t a, int bits) {
    uint16_t saved_cf = c->flags & X86_CF;
    uint16_t res = x16_sub_flags(c, a, 1u, 0u, bits);
    c->flags = (uint16_t)((c->flags & ~X86_CF) | saved_cf);
    return res;
}
JANUS_INLINE uint16_t x16_logic_flags(janus_x86_16_cpu_t *c, uint16_t res, int bits) {
    uint16_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    c->flags = (uint16_t)((c->flags & ~X86_ARITH_MASK) | x16_szp(res, bits));
    return res & mask;
}
JANUS_INLINE uint16_t x16_shl_flags(janus_x86_16_cpu_t *c, uint16_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    cnt &= 31u;
    uint32_t ua = a & mask;
    if (cnt == 0u) return (uint16_t)ua;
    uint16_t res = (cnt >= (uint32_t)bits) ? 0u : (uint16_t)((ua << cnt) & mask);
    uint16_t cf = (cnt <= (uint32_t)bits) ? (uint16_t)((ua >> (bits - cnt)) & 1u) : 0u;
    uint16_t fl = x16_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u) {
        uint16_t msb = (uint16_t)((res >> (bits - 1)) & 1u);
        if (msb ^ cf) fl |= X86_OF;
    }
    c->flags = (uint16_t)((c->flags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl);
    return res;
}
JANUS_INLINE uint16_t x16_shr_flags(janus_x86_16_cpu_t *c, uint16_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    cnt &= 31u;
    uint32_t ua = a & mask;
    if (cnt == 0u) return (uint16_t)ua;
    uint16_t res = (cnt >= (uint32_t)bits) ? 0u : (uint16_t)(ua >> cnt);
    uint16_t cf = (cnt <= (uint32_t)bits) ? (uint16_t)((ua >> (cnt - 1u)) & 1u) : 0u;
    uint16_t fl = x16_szp(res, bits) | (cf ? X86_CF : 0u);
    if (cnt == 1u && ((ua >> (bits - 1)) & 1u)) fl |= X86_OF;
    c->flags = (uint16_t)((c->flags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl);
    return res;
}
JANUS_INLINE uint16_t x16_sar_flags(janus_x86_16_cpu_t *c, uint16_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    cnt &= 31u;
    int32_t sa = (bits == 8) ? (int32_t)(int8_t)a : (int32_t)(int16_t)a;
    if (cnt == 0u) return (uint16_t)(a & mask);
    uint16_t res, cf;
    if (cnt >= (uint32_t)bits) {
        res = (sa < 0) ? (uint16_t)mask : 0u;
        cf = (sa < 0) ? 1u : 0u;
    } else {
        uint32_t ua = (uint32_t)sa;
        res = (uint16_t)(((sa < 0) ? ((ua >> cnt) | (~0u << (32u - cnt))) : (ua >> cnt)) & mask);
        cf = (uint16_t)((ua >> (cnt - 1u)) & 1u);
    }
    uint16_t fl = x16_szp(res, bits) | (cf ? X86_CF : 0u);
    c->flags = (uint16_t)((c->flags & ~(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | fl);
    return res;
}
JANUS_INLINE uint16_t x16_rol_flags(janus_x86_16_cpu_t *c, uint16_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return (uint16_t)ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint16_t res = eff ? (uint16_t)(((ua << eff) | (ua >> (bits - eff))) & mask) : (uint16_t)ua;
    uint16_t cf = res & 1u;
    c->flags = (uint16_t)((c->flags & ~X86_CF) | (cf ? X86_CF : 0u));
    if (raw_cnt == 1u) {
        uint16_t msb = (uint16_t)((res >> (bits - 1)) & 1u);
        c->flags = (uint16_t)((c->flags & ~X86_OF) | ((msb ^ cf) ? X86_OF : 0u));
    }
    return res;
}
JANUS_INLINE uint16_t x16_ror_flags(janus_x86_16_cpu_t *c, uint16_t a, uint32_t cnt, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : 0xFFFFu;
    uint32_t raw_cnt = cnt & 31u;
    uint32_t ua = a & mask;
    if (raw_cnt == 0u) return (uint16_t)ua;
    uint32_t eff = raw_cnt % (uint32_t)bits;
    uint16_t res = eff ? (uint16_t)(((ua >> eff) | (ua << (bits - eff))) & mask) : (uint16_t)ua;
    uint16_t cf = (uint16_t)((res >> (bits - 1)) & 1u);
    c->flags = (uint16_t)((c->flags & ~X86_CF) | (cf ? X86_CF : 0u));
    if (raw_cnt == 1u) {
        uint16_t b1 = (uint16_t)((res >> (bits - 1)) & 1u);
        uint16_t b2 = (uint16_t)((res >> (bits - 2)) & 1u);
        c->flags = (uint16_t)((c->flags & ~X86_OF) | ((b1 ^ b2) ? X86_OF : 0u));
    }
    return res;
}
JANUS_INLINE int x16_cc_o(const janus_x86_16_cpu_t *c)  { return (c->flags & X86_OF) != 0; }
JANUS_INLINE int x16_cc_b(const janus_x86_16_cpu_t *c)  { return (c->flags & X86_CF) != 0; }
JANUS_INLINE int x16_cc_e(const janus_x86_16_cpu_t *c)  { return (c->flags & X86_ZF) != 0; }
JANUS_INLINE int x16_cc_be(const janus_x86_16_cpu_t *c) { return (c->flags & (X86_CF | X86_ZF)) != 0; }
JANUS_INLINE int x16_cc_s(const janus_x86_16_cpu_t *c)  { return (c->flags & X86_SF) != 0; }
JANUS_INLINE int x16_cc_p(const janus_x86_16_cpu_t *c)  { return (c->flags & X86_PF) != 0; }
JANUS_INLINE int x16_cc_l(const janus_x86_16_cpu_t *c)  { return (((c->flags & X86_SF) != 0) != ((c->flags & X86_OF) != 0)); }
JANUS_INLINE int x16_cc_le(const janus_x86_16_cpu_t *c) { return ((c->flags & X86_ZF) != 0) || x16_cc_l(c); }
JANUS_INLINE void x16_push16(janus_x86_16_cpu_t *c, uint16_t v) {
    c->r[X16_SP] = (uint16_t)(c->r[X16_SP] - 2u);
    janus_mem_w16(c->bus, x16_lin(c, c->seg[X16_SS], c->r[X16_SP]), v);
}
JANUS_INLINE uint16_t x16_pop16(janus_x86_16_cpu_t *c) {
    uint16_t v = janus_mem_r16(c->bus, x16_lin(c, c->seg[X16_SS], c->r[X16_SP]));
    c->r[X16_SP] = (uint16_t)(c->r[X16_SP] + 2u);
    return v;
}
JANUS_INLINE uint32_t x16_port_in(janus_x86_16_cpu_t *c, uint16_t port, int width) {
    return (c->bus && c->bus->port_in) ? c->bus->port_in(c->bus, port, width) : 0xFFFFFFFFu;
}
JANUS_INLINE void x16_port_out(janus_x86_16_cpu_t *c, uint16_t port, uint32_t val, int width) {
    if (c->bus && c->bus->port_out) c->bus->port_out(c->bus, port, val, width);
}
#endif /* JANUS_NEED_X86_16_RUNTIME */

#ifdef JANUS_NEED_M68K_RUNTIME
/* ============================================================================
 * Classic Mac OS System 1-7 Motorola 68000-68040 Big-Endian Runtime
 * ============================================================================ */
#define M68K_CCR_C 0x0001u
#define M68K_CCR_V 0x0002u
#define M68K_CCR_Z 0x0004u
#define M68K_CCR_N 0x0008u
#define M68K_CCR_X 0x0010u

static JANUS_NOINLINE uint16_t janus_be_r16(janus_bus_t *bus, uint32_t addr) {
    uint32_t b0 = janus_mem_r8(bus, addr);
    uint32_t b1 = janus_mem_r8(bus, addr + 1u);
    return (uint16_t)((b0 << 8) | b1);
}
static JANUS_NOINLINE uint32_t janus_be_r32(janus_bus_t *bus, uint32_t addr) {
    uint32_t b0 = janus_mem_r8(bus, addr);
    uint32_t b1 = janus_mem_r8(bus, addr + 1u);
    uint32_t b2 = janus_mem_r8(bus, addr + 2u);
    uint32_t b3 = janus_mem_r8(bus, addr + 3u);
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}
static JANUS_NOINLINE void janus_be_w16(janus_bus_t *bus, uint32_t addr, uint16_t v) {
    janus_mem_w8(bus, addr, (uint8_t)(v >> 8));
    janus_mem_w8(bus, addr + 1u, (uint8_t)(v & 0xFFu));
}
static JANUS_NOINLINE void janus_be_w32(janus_bus_t *bus, uint32_t addr, uint32_t v) {
    janus_mem_w8(bus, addr, (uint8_t)(v >> 24));
    janus_mem_w8(bus, addr + 1u, (uint8_t)((v >> 16) & 0xFFu));
    janus_mem_w8(bus, addr + 2u, (uint8_t)((v >> 8) & 0xFFu));
    janus_mem_w8(bus, addr + 3u, (uint8_t)(v & 0xFFu));
}

typedef struct janus_m68k_cpu janus_m68k_cpu_t;
typedef void (*janus_m68k_trap_fn)(janus_m68k_cpu_t *cpu, uint16_t trap_word);
typedef void (*janus_m68k_import_fn)(janus_m68k_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_m68k_cpu {
    uint32_t d[8];        /* D0..D7 */
    uint32_t a[8];        /* A0..A7 (A7 = SP) */
    uint32_t pc;
    uint16_t sr;          /* Status Register (low 5 bits = X,N,Z,V,C) */
    janus_bus_t *bus;
    janus_m68k_trap_fn on_trap;       /* Classic Mac OS A-line Toolbox/OS traps 0xA000..0xAFFF */
    janus_m68k_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint32_t m68k_mask(int bits) {
    return (bits == 8) ? 0xFFu : ((bits == 16) ? 0xFFFFu : 0xFFFFFFFFu);
}
JANUS_INLINE uint32_t m68k_sign(int bits) {
    return (bits == 8) ? 0x80u : ((bits == 16) ? 0x8000u : 0x80000000u);
}
JANUS_INLINE void m68k_set_nz(janus_m68k_cpu_t *c, uint32_t val, int bits) {
    uint32_t m = m68k_mask(bits);
    uint32_t v = val & m;
    c->sr &= (uint16_t)~(M68K_CCR_N | M68K_CCR_Z | M68K_CCR_V | M68K_CCR_C);
    if (v == 0u) c->sr |= M68K_CCR_Z;
    if (v & m68k_sign(bits)) c->sr |= M68K_CCR_N;
}
JANUS_INLINE uint32_t m68k_add(janus_m68k_cpu_t *c, uint32_t dst, uint32_t src, int bits, int with_x) {
    uint32_t m = m68k_mask(bits), s = m68k_sign(bits);
    uint64_t ud = dst & m, us = src & m, ux = (with_x && (c->sr & M68K_CCR_X)) ? 1ull : 0ull;
    uint64_t sum = ud + us + ux;
    uint32_t res = (uint32_t)(sum & m);
    uint16_t f = 0u;
    if (res & s) f |= M68K_CCR_N;
    if (with_x) { if (res == 0u && (c->sr & M68K_CCR_Z)) f |= M68K_CCR_Z; }
    else { if (res == 0u) f |= M68K_CCR_Z; }
    if (sum > m) f |= (M68K_CCR_C | M68K_CCR_X);
    if (((~(uint32_t)(ud ^ us)) & ((uint32_t)ud ^ res) & s) != 0u) f |= M68K_CCR_V;
    c->sr = (uint16_t)((c->sr & ~0x1Fu) | f);
    return res;
}
JANUS_INLINE uint32_t m68k_sub(janus_m68k_cpu_t *c, uint32_t dst, uint32_t src, int bits, int with_x, int set_x) {
    uint32_t m = m68k_mask(bits), s = m68k_sign(bits);
    uint64_t ud = dst & m, us = src & m, ux = (with_x && (c->sr & M68K_CCR_X)) ? 1ull : 0ull;
    uint32_t res = (uint32_t)((ud - us - ux) & m);
    uint16_t f = set_x ? 0u : (c->sr & M68K_CCR_X);
    if (res & s) f |= M68K_CCR_N;
    if (with_x) { if (res == 0u && (c->sr & M68K_CCR_Z)) f |= M68K_CCR_Z; }
    else { if (res == 0u) f |= M68K_CCR_Z; }
    if (ud < us + ux) { f |= M68K_CCR_C; if (set_x) f |= M68K_CCR_X; }
    if ((((uint32_t)(ud ^ us)) & ((uint32_t)ud ^ res) & s) != 0u) f |= M68K_CCR_V;
    c->sr = (uint16_t)((c->sr & ~0x1Fu) | f);
    return res;
}
JANUS_INLINE int m68k_cond(const janus_m68k_cpu_t *c, int cc) {
    int cf = (c->sr & M68K_CCR_C) != 0;
    int vf = (c->sr & M68K_CCR_V) != 0;
    int zf = (c->sr & M68K_CCR_Z) != 0;
    int nf = (c->sr & M68K_CCR_N) != 0;
    switch (cc & 0xF) {
        case 0: return 1;                   /* T */
        case 1: return 0;                   /* F */
        case 2: return !cf && !zf;          /* HI */
        case 3: return cf || zf;            /* LS */
        case 4: return !cf;                 /* CC */
        case 5: return cf;                  /* CS */
        case 6: return !zf;                 /* NE */
        case 7: return zf;                  /* EQ */
        case 8: return !vf;                 /* VC */
        case 9: return vf;                  /* VS */
        case 10: return !nf;                /* PL */
        case 11: return nf;                 /* MI */
        case 12: return nf == vf;           /* GE */
        case 13: return nf != vf;           /* LT */
        case 14: return !zf && (nf == vf);  /* GT */
        case 15: return zf || (nf != vf);   /* LE */
        default: return 0;
    }
}
JANUS_INLINE void m68k_push32(janus_m68k_cpu_t *c, uint32_t v) {
    c->a[7] -= 4u;
    janus_be_w32(c->bus, c->a[7], v);
}
JANUS_INLINE uint32_t m68k_pop32(janus_m68k_cpu_t *c) {
    uint32_t v = janus_be_r32(c->bus, c->a[7]);
    c->a[7] += 4u;
    return v;
}
#endif /* JANUS_NEED_M68K_RUNTIME */

#ifdef JANUS_NEED_PPC_BE_RUNTIME
/* ============================================================================
 * PowerPC 32-bit Big-Endian Runtime (Classic Mac OS 7.5-9 PEF, OS X PPC, Linux PPC)
 * ============================================================================ */
#ifndef JANUS_NEED_M68K_RUNTIME
static JANUS_NOINLINE uint16_t janus_be_r16(janus_bus_t *bus, uint32_t addr) {
    return (uint16_t)(((uint32_t)janus_mem_r8(bus, addr) << 8) | janus_mem_r8(bus, addr + 1u));
}
static JANUS_NOINLINE uint32_t janus_be_r32(janus_bus_t *bus, uint32_t addr) {
    return ((uint32_t)janus_mem_r8(bus, addr) << 24) | ((uint32_t)janus_mem_r8(bus, addr + 1u) << 16)
         | ((uint32_t)janus_mem_r8(bus, addr + 2u) << 8) | (uint32_t)janus_mem_r8(bus, addr + 3u);
}
static JANUS_NOINLINE void janus_be_w16(janus_bus_t *bus, uint32_t addr, uint16_t v) {
    janus_mem_w8(bus, addr, (uint8_t)(v >> 8));
    janus_mem_w8(bus, addr + 1u, (uint8_t)(v & 0xFFu));
}
static JANUS_NOINLINE void janus_be_w32(janus_bus_t *bus, uint32_t addr, uint32_t v) {
    janus_mem_w8(bus, addr, (uint8_t)(v >> 24));
    janus_mem_w8(bus, addr + 1u, (uint8_t)((v >> 16) & 0xFFu));
    janus_mem_w8(bus, addr + 2u, (uint8_t)((v >> 8) & 0xFFu));
    janus_mem_w8(bus, addr + 3u, (uint8_t)(v & 0xFFu));
}
#endif

typedef struct janus_ppc_be_cpu janus_ppc_be_cpu_t;
typedef void (*janus_ppc_be_import_fn)(janus_ppc_be_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_ppc_be_cpu {
    uint32_t gpr[32];
    uint32_t cr;
    uint32_t xer;
    uint32_t lr;
    uint32_t ctr;
    uint32_t pc;
    janus_bus_t *bus;
    janus_ppc_be_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint32_t ppc_be_rotl32(uint32_t v, uint32_t sh) {
    sh &= 31u; return sh ? ((v << sh) | (v >> (32u - sh))) : v;
}
JANUS_INLINE uint32_t ppc_be_mask32(uint32_t mb, uint32_t me) {
    uint32_t m_start = 0xFFFFFFFFu >> (mb & 31u);
    uint32_t m_end = 0xFFFFFFFFu << (31u - (me & 31u));
    return (mb <= me) ? (m_start & m_end) : (m_start | m_end);
}
JANUS_INLINE void ppc_be_set_cr_s(janus_ppc_be_cpu_t *c, int crf, int32_t a, int32_t b) {
    uint32_t bits = (a < b) ? 8u : ((a > b) ? 4u : 2u);
    if (c->xer & 0x80000000u) bits |= 1u;
    uint32_t sh = (uint32_t)((7 - (crf & 7)) * 4);
    c->cr = (c->cr & ~(0xFu << sh)) | (bits << sh);
}
JANUS_INLINE void ppc_be_set_cr_u(janus_ppc_be_cpu_t *c, int crf, uint32_t a, uint32_t b) {
    uint32_t bits = (a < b) ? 8u : ((a > b) ? 4u : 2u);
    if (c->xer & 0x80000000u) bits |= 1u;
    uint32_t sh = (uint32_t)((7 - (crf & 7)) * 4);
    c->cr = (c->cr & ~(0xFu << sh)) | (bits << sh);
}
JANUS_INLINE int ppc_be_cr_bit(const janus_ppc_be_cpu_t *c, int bi) {
    return (int)((c->cr >> (31 - (bi & 31))) & 1u);
}
JANUS_INLINE uint32_t ppc_be_clz32(uint32_t v) {
    if (v == 0u) return 32u;
    uint32_t n = 0; while ((v & 0x80000000u) == 0) { n++; v <<= 1; } return n;
}
#endif /* JANUS_NEED_PPC_BE_RUNTIME */

#ifdef JANUS_NEED_RISCV64_RUNTIME
/* ============================================================================
 * Linux RISC-V 64-bit (RV64IMAC) Runtime (stack-allocated, SMP/IRQL-safe)
 * ============================================================================ */
#define JANUS_RV64_IMPORT_BASE  0xFFFF000000000000ull
#define JANUS_RV64_IMPORT_MASK  0xFFFFFFFF00000000ull
#define JANUS_RV64_RET_SENTINEL 0xFFFFDEADDEAD0000ull

typedef struct janus_rv64_mem_region {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_rv64_mem_region_t;

typedef struct janus_rv64_bus janus_rv64_bus_t;
typedef uint64_t (*janus_rv64_mmio_r_fn)(janus_rv64_bus_t *bus, uint64_t addr, int width);
typedef void     (*janus_rv64_mmio_w_fn)(janus_rv64_bus_t *bus, uint64_t addr, uint64_t val, int width);

struct janus_rv64_bus {
    janus_rv64_mem_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_rv64_mmio_r_fn mmio_read;
    janus_rv64_mmio_w_fn mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint64_t last_fault_addr;
    uint32_t trap_count;
    uint64_t last_trap_target;
    janus_monitor_t monitor;
    /* Set before execution when multiple buses alias the same host RAM.
     * All participating buses must use one zero-initialized monitor. */
    janus_monitor_t *shared_monitor;
};
JANUS_INLINE janus_monitor_t *janus_rv64_monitor(janus_rv64_bus_t *bus) {
    return bus->shared_monitor ? bus->shared_monitor : &bus->monitor;
}

static inline int janus_rv64_bus_map(janus_rv64_bus_t *bus, uint64_t base, uint64_t size,
                                     uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_rv64_mem_region_t *r = &bus->regions[bus->region_count++];
    r->base = base; r->size = size; r->host = host; r->flags = flags;
    return 0;
}
static JANUS_NOINLINE uint8_t *janus_rv64_bus_translate(janus_rv64_bus_t *bus, uint64_t addr,
                                                        uint64_t len, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_rv64_mem_region_t *r = &bus->regions[i];
        uint64_t off = addr - r->base;
        if (addr >= r->base && off < r->size && len <= r->size - off) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + off) : (uint8_t *)0;
        }
    }
    bus->fault_count++; bus->last_fault_addr = addr;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}
static JANUS_NOINLINE uint8_t janus_rv64_mem_r8(janus_rv64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1); return p ? *(volatile uint8_t *)p : 0; }
    return (uint8_t)janus_mon_read(janus_rv64_monitor(bus), p, 1);
}
static JANUS_NOINLINE uint16_t janus_rv64_mem_r16(janus_rv64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2); return p ? *(volatile uint16_t *)p : 0; }
    return (uint16_t)janus_mon_read(janus_rv64_monitor(bus), p, 2);
}
static JANUS_NOINLINE uint32_t janus_rv64_mem_r32(janus_rv64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint32_t)bus->mmio_read(bus, addr, 4); return p ? *(volatile uint32_t *)p : 0; }
    return (uint32_t)janus_mon_read(janus_rv64_monitor(bus), p, 4);
}
static JANUS_NOINLINE uint64_t janus_rv64_mem_r64(janus_rv64_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return bus->mmio_read(bus, addr, 8); return p ? *(volatile uint64_t *)p : 0; }
    return (uint64_t)janus_mon_read(janus_rv64_monitor(bus), p, 8);
}
static JANUS_NOINLINE void janus_rv64_mem_w8(janus_rv64_bus_t *bus, uint64_t addr, uint8_t v) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 1); return; } if (p) *(volatile uint8_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_rv64_monitor(bus), p, 1);
    *p = v;
    janus_mon_unlock(janus_rv64_monitor(bus));
}
static JANUS_NOINLINE void janus_rv64_mem_w16(janus_rv64_bus_t *bus, uint64_t addr, uint16_t v) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 2); return; } if (p) *(volatile uint16_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_rv64_monitor(bus), p, 2);
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    janus_mon_unlock(janus_rv64_monitor(bus));
}
static JANUS_NOINLINE void janus_rv64_mem_w32(janus_rv64_bus_t *bus, uint64_t addr, uint32_t v) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 4); return; } if (p) *(volatile uint32_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_rv64_monitor(bus), p, 4);
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    janus_mon_unlock(janus_rv64_monitor(bus));
}
static JANUS_NOINLINE void janus_rv64_mem_w64(janus_rv64_bus_t *bus, uint64_t addr, uint64_t v) {
    uint32_t fl = 0; uint8_t *p = janus_rv64_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 8); return; } if (p) *(volatile uint64_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    janus_mon_write(janus_rv64_monitor(bus), p, 8);
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (i * 8));
    janus_mon_unlock(janus_rv64_monitor(bus));
}

typedef struct janus_rv64_cpu janus_rv64_cpu_t;
typedef void (*janus_rv64_import_fn)(janus_rv64_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_rv64_cpu {
    uint64_t x[32];       /* x0=0, x1=ra, x2=sp, x10..x17=a0..a7 */
    uint64_t pc;
    janus_rv64_bus_t *bus;
    janus_rv64_import_fn on_import;
    int halted;
    uint64_t block_count;
    uint64_t reservation;
};
JANUS_INLINE uint8_t *janus_rv64_atomic_ptr(janus_rv64_cpu_t *c, uint64_t addr, unsigned n,
                                          int store) {
    uint32_t flags = 0;
    uint8_t *p = janus_rv64_bus_translate(c->bus, addr, n, &flags);
    if (!p || (addr & (n-1u)) || (flags & JANUS_MEM_MMIO) || (store && (flags & JANUS_MEM_RO))) {
        c->reservation = 0;
        c->halted = 1;
        c->bus->trap_count++;
        c->bus->last_trap_target = addr;
        return 0;
    }
    return p;
}
JANUS_INLINE uint64_t janus_rv64_rmw(janus_rv64_cpu_t *c, uint64_t addr, unsigned n,
                                 janus_rmw_op_t op, uint64_t v, uint64_t expected) {
    uint8_t *p = janus_rv64_atomic_ptr(c, addr, n, 1);
    return p ? janus_mon_rmw(janus_rv64_monitor(c->bus), p, n, op, v, expected) : 0;
}
JANUS_INLINE uint64_t janus_rv64_exclusive(janus_rv64_cpu_t *c, uint64_t addr, unsigned n,
                                          int store, uint64_t value) {
    uint8_t *p = janus_rv64_atomic_ptr(c, addr, n, store);
    if (!p) return 1;
    return janus_mon_access(janus_rv64_monitor(c->bus), c, &c->reservation, p, n, store, value);
}


JANUS_INLINE uint64_t rv64_r(const janus_rv64_cpu_t *c, int idx) { return (idx == 0) ? 0ull : c->x[idx & 31]; }
JANUS_INLINE void rv64_w(janus_rv64_cpu_t *c, int idx, uint64_t v) { if (idx & 31) c->x[idx & 31] = v; }
JANUS_INLINE uint64_t rv64_sra64(uint64_t v, uint32_t sh) {
    sh &= 63u; if (!sh) return v;
    return (v >> 63) ? ((v >> sh) | (~0ull << (64u - sh))) : (v >> sh);
}
JANUS_INLINE uint64_t rv64_sra32(uint32_t v, uint32_t sh) {
    sh &= 31u;
    uint32_t r = sh ? (((v >> 31) ? ((v >> sh) | (~0u << (32u - sh))) : (v >> sh))) : v;
    return (uint64_t)(int64_t)(int32_t)r;
}
JANUS_INLINE uint64_t rv64_mulhu(uint64_t a, uint64_t b) {
#ifdef __SIZEOF_INT128__
    return (uint64_t)(((__uint128_t)a * (__uint128_t)b) >> 64);
#else
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t p0 = al * bl, p1 = al * bh, p2 = ah * bl, p3 = ah * bh;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    return p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
#endif
}
JANUS_INLINE uint64_t rv64_mulh(uint64_t a, uint64_t b) {
    uint64_t hi = rv64_mulhu(a, b);
    if ((int64_t)a < 0) hi -= b;
    if ((int64_t)b < 0) hi -= a;
    return hi;
}
JANUS_INLINE uint64_t rv64_mulhsu(uint64_t a, uint64_t b) {
    uint64_t hi = rv64_mulhu(a, b);
    if ((int64_t)a < 0) hi -= b;
    return hi;
}
JANUS_INLINE uint64_t rv64_div(uint64_t a, uint64_t b) {
    if (b == 0ull) return ~0ull;
    if ((int64_t)a == INT64_MIN && (int64_t)b == -1) return (uint64_t)INT64_MIN;
    return (uint64_t)((int64_t)a / (int64_t)b);
}
JANUS_INLINE uint64_t rv64_divu(uint64_t a, uint64_t b) { return b ? (a / b) : ~0ull; }
JANUS_INLINE uint64_t rv64_rem(uint64_t a, uint64_t b) {
    if (b == 0ull) return a;
    if ((int64_t)a == INT64_MIN && (int64_t)b == -1) return 0ull;
    return (uint64_t)((int64_t)a % (int64_t)b);
}
JANUS_INLINE uint64_t rv64_remu(uint64_t a, uint64_t b) { return b ? (a % b) : a; }
#endif /* JANUS_NEED_RISCV64_RUNTIME */

/* =========================================================================
 * Apple II (1977) MOS 6502 / 65C02 8-bit CPU Runtime (strictly #ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_6502_RUNTIME
enum {
    M6502_C = 0x01u, /* Carry */
    M6502_Z = 0x02u, /* Zero */
    M6502_I = 0x04u, /* Interrupt Disable */
    M6502_D = 0x08u, /* Decimal (BCD) Mode */
    M6502_B = 0x10u, /* Break */
    M6502_U = 0x20u, /* Unused (always 1 when pushed) */
    M6502_V = 0x40u, /* Overflow */
    M6502_N = 0x80u  /* Negative */
};

typedef struct janus_6502_cpu janus_6502_cpu_t;
typedef void (*janus_6502_brk_fn)(janus_6502_cpu_t *cpu, uint16_t pc);
typedef void (*janus_6502_import_fn)(janus_6502_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_6502_cpu {
    uint8_t a, x, y, sp, p;
    uint16_t pc;
    janus_bus_t *bus;
    janus_6502_brk_fn on_brk;
    janus_6502_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint8_t m6502_r8(janus_6502_cpu_t *c, uint16_t addr) {
    return janus_mem_r8(c->bus, (uint32_t)addr);
}
JANUS_INLINE void m6502_w8(janus_6502_cpu_t *c, uint16_t addr, uint8_t v) {
    janus_mem_w8(c->bus, (uint32_t)addr, v);
}
JANUS_INLINE uint16_t m6502_r16(janus_6502_cpu_t *c, uint16_t addr) {
    uint16_t lo = (uint16_t)m6502_r8(c, addr);
    uint16_t hi = (uint16_t)m6502_r8(c, (uint16_t)(addr + 1u));
    return (uint16_t)(lo | (hi << 8));
}
JANUS_INLINE uint16_t m6502_r16_zp(janus_6502_cpu_t *c, uint8_t zp) {
    uint16_t lo = (uint16_t)m6502_r8(c, (uint16_t)zp);
    uint16_t hi = (uint16_t)m6502_r8(c, (uint16_t)((uint8_t)(zp + 1u)));
    return (uint16_t)(lo | (hi << 8));
}
JANUS_INLINE uint16_t m6502_r16_ind_bug(janus_6502_cpu_t *c, uint16_t addr) {
    /* Authentic NMOS 6502 JMP ($xxFF) page-boundary wrap quirk */
    uint16_t lo = (uint16_t)m6502_r8(c, addr);
    uint16_t hi_addr = (uint16_t)((addr & 0xFF00u) | ((addr + 1u) & 0x00FFu));
    uint16_t hi = (uint16_t)m6502_r8(c, hi_addr);
    return (uint16_t)(lo | (hi << 8));
}
JANUS_INLINE void m6502_push(janus_6502_cpu_t *c, uint8_t v) {
    m6502_w8(c, (uint16_t)(0x0100u | (uint16_t)c->sp), v);
    c->sp = (uint8_t)(c->sp - 1u);
}
JANUS_INLINE uint8_t m6502_pop(janus_6502_cpu_t *c) {
    c->sp = (uint8_t)(c->sp + 1u);
    return m6502_r8(c, (uint16_t)(0x0100u | (uint16_t)c->sp));
}
JANUS_INLINE uint8_t m6502_set_nz(janus_6502_cpu_t *c, uint8_t v) {
    c->p = (uint8_t)((c->p & ~(M6502_N | M6502_Z)) | (v == 0u ? M6502_Z : 0u) | (v & 0x80u));
    return v;
}
JANUS_INLINE void m6502_cmp(janus_6502_cpu_t *c, uint8_t reg, uint8_t val) {
    uint16_t diff = (uint16_t)reg - (uint16_t)val;
    c->p = (uint8_t)((c->p & ~(M6502_N | M6502_Z | M6502_C))
        | (reg >= val ? M6502_C : 0u)
        | (((uint8_t)diff == 0u) ? M6502_Z : 0u)
        | ((uint8_t)diff & 0x80u));
}
JANUS_INLINE void m6502_adc(janus_6502_cpu_t *c, uint8_t val) {
    uint16_t cin = (c->p & M6502_C) ? 1u : 0u;
    uint16_t bin = (uint16_t)c->a + (uint16_t)val + cin;
    uint8_t bin8 = (uint8_t)bin;
    uint8_t ovf = (uint8_t)((~(c->a ^ val) & (c->a ^ bin8) & 0x80u) ? M6502_V : 0u);
    if (c->p & M6502_D) {
        uint16_t lo = (uint16_t)(c->a & 0x0Fu) + (uint16_t)(val & 0x0Fu) + cin;
        if (lo > 9u) lo += 6u;
        uint16_t hi = (uint16_t)(c->a >> 4) + (uint16_t)(val >> 4) + (lo > 0x0Fu ? 1u : 0u);
        uint8_t zf = (bin8 == 0u) ? M6502_Z : 0u;
        uint8_t nf = (uint8_t)((hi << 4) & 0x80u);
        if (hi > 9u) hi += 6u;
        uint8_t cf = (hi > 0x0Fu) ? M6502_C : 0u;
        c->a = (uint8_t)(((hi & 0x0Fu) << 4) | (lo & 0x0Fu));
        c->p = (uint8_t)((c->p & ~(M6502_N | M6502_V | M6502_Z | M6502_C)) | nf | ovf | zf | cf);
    } else {
        c->a = bin8;
        c->p = (uint8_t)((c->p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
            | (bin > 0xFFu ? M6502_C : 0u) | ovf
            | (bin8 == 0u ? M6502_Z : 0u) | (bin8 & 0x80u));
    }
}
JANUS_INLINE void m6502_sbc(janus_6502_cpu_t *c, uint8_t val) {
    uint16_t borrow = (c->p & M6502_C) ? 0u : 1u;
    uint16_t bin = (uint16_t)c->a - (uint16_t)val - borrow;
    uint8_t bin8 = (uint8_t)bin;
    uint8_t ovf = (uint8_t)(((c->a ^ val) & (c->a ^ bin8) & 0x80u) ? M6502_V : 0u);
    uint8_t cf = (bin < 0x100u) ? M6502_C : 0u;
    if (c->p & M6502_D) {
        int lo = (int)(c->a & 0x0Fu) - (int)(val & 0x0Fu) - (int)borrow;
        int hb = 0;
        if (lo < 0) { lo = (lo - 6) & 0x0F; hb = 1; }
        int hi = (int)(c->a >> 4) - (int)(val >> 4) - hb;
        if (hi < 0) { hi = (hi - 6) & 0x0F; }
        c->a = (uint8_t)(((hi & 0x0F) << 4) | (lo & 0x0F));
        c->p = (uint8_t)((c->p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
            | cf | ovf | (bin8 == 0u ? M6502_Z : 0u) | (bin8 & 0x80u));
    } else {
        c->a = bin8;
        c->p = (uint8_t)((c->p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
            | cf | ovf | (bin8 == 0u ? M6502_Z : 0u) | (bin8 & 0x80u));
    }
}
#endif /* JANUS_NEED_6502_RUNTIME */

/* =========================================================================
 * Sun SPARC V8 (32-bit) & SPARC V9 (64-bit) Runtime (strictly #ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_SPARC_RUNTIME
enum {
    SPARC_C = 1u,
    SPARC_V = 2u,
    SPARC_Z = 4u,
    SPARC_N = 8u
};

typedef struct janus_sparc_bus janus_sparc_bus_t;
typedef uint64_t (*janus_sparc_mmio_read_fn)(janus_sparc_bus_t *bus, uint64_t addr, int width);
typedef void (*janus_sparc_mmio_write_fn)(janus_sparc_bus_t *bus, uint64_t addr, uint64_t val, int width);

typedef struct {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_sparc_region_t;

struct janus_sparc_bus {
    janus_sparc_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_sparc_mmio_read_fn mmio_read;
    janus_sparc_mmio_write_fn mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint32_t trap_count;
};

JANUS_INLINE int janus_sparc_bus_map(janus_sparc_bus_t *bus, uint64_t base, uint64_t size, uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_sparc_region_t *r = &bus->regions[bus->region_count++];
    r->base = base; r->size = size; r->host = host; r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_sparc_bus_translate(janus_sparc_bus_t *bus, uint64_t addr, uint64_t width, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_sparc_region_t *r = &bus->regions[i];
        if (addr >= r->base && (addr - r->base) + width <= r->size) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + (addr - r->base)) : (uint8_t *)0;
        }
    }
    bus->fault_count++;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}

/* SPARC is Big-Endian */
static JANUS_NOINLINE uint8_t janus_sparc_mem_r8(janus_sparc_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1); return p ? *(volatile uint8_t *)p : 0; }
    return p ? *p : 0;
}
static JANUS_NOINLINE uint16_t janus_sparc_mem_r16(janus_sparc_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2); return p ? *(volatile uint16_t *)p : 0; }
    return p ? (uint16_t)(((uint16_t)p[0] << 8) | p[1]) : 0;
}
static JANUS_NOINLINE uint32_t janus_sparc_mem_r32(janus_sparc_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint32_t)bus->mmio_read(bus, addr, 4); return p ? *(volatile uint32_t *)p : 0; }
    return p ? (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]) : 0;
}
static JANUS_NOINLINE uint64_t janus_sparc_mem_r64(janus_sparc_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return bus->mmio_read(bus, addr, 8); return p ? *(volatile uint64_t *)p : 0; }
    if (!p) return 0;
    uint64_t r = 0; for (int i = 0; i < 8; ++i) r = (r << 8) | p[i]; return r;
}
static JANUS_NOINLINE void janus_sparc_mem_w8(janus_sparc_bus_t *bus, uint64_t addr, uint8_t v) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 1); return; } if (p) *(volatile uint8_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return; *p = v;
}
static JANUS_NOINLINE void janus_sparc_mem_w16(janus_sparc_bus_t *bus, uint64_t addr, uint16_t v) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 2); return; } if (p) *(volatile uint16_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return; p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static JANUS_NOINLINE void janus_sparc_mem_w32(janus_sparc_bus_t *bus, uint64_t addr, uint32_t v) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 4); return; } if (p) *(volatile uint32_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static JANUS_NOINLINE void janus_sparc_mem_w64(janus_sparc_bus_t *bus, uint64_t addr, uint64_t v) {
    uint32_t fl = 0; uint8_t *p = janus_sparc_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 8); return; } if (p) *(volatile uint64_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> ((7 - i) * 8));
}

typedef struct janus_sparc_cpu janus_sparc_cpu_t;
typedef void (*janus_sparc_import_fn)(janus_sparc_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_sparc_cpu {
    uint64_t g[8];         /* %g0..%g7 (%g0 is hardwired 0) */
    uint64_t win[8][16];   /* 8 register windows: [0..7]=outs (%o), [8..15]=locals (%l); next window [0..7]=ins (%i) */
    uint32_t cwp;          /* Current Window Pointer (0..7) */
    uint64_t y;            /* SPARC V8 Y register */
    uint32_t icc;          /* 32-bit condition codes N(8) Z(4) V(2) C(1) */
    uint32_t xcc;          /* 64-bit condition codes (SPARC V9) */
    uint64_t pc, npc;
    int is64;
    janus_sparc_bus_t *bus;
    janus_sparc_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint64_t sparc_r(const janus_sparc_cpu_t *c, int reg) {
    reg &= 31;
    uint64_t v = 0;
    if (reg == 0) return 0ull;
    if (reg < 8) v = c->g[reg];
    else if (reg < 24) v = c->win[c->cwp & 7u][reg - 8];
    else v = c->win[(c->cwp + 1u) & 7u][reg - 24];
    return c->is64 ? v : (uint64_t)(uint32_t)v;
}
JANUS_INLINE void sparc_w(janus_sparc_cpu_t *c, int reg, uint64_t v) {
    reg &= 31;
    if (reg == 0) return;
    if (!c->is64) v = (uint64_t)(uint32_t)v;
    if (reg < 8) c->g[reg] = v;
    else if (reg < 24) c->win[c->cwp & 7u][reg - 8] = v;
    else c->win[(c->cwp + 1u) & 7u][reg - 24] = v;
}
JANUS_INLINE void sparc_save(janus_sparc_cpu_t *c, int rs1, uint64_t op2, int rd) {
    uint64_t sum = sparc_r(c, rs1) + op2;
    c->cwp = (c->cwp - 1u) & 7u;
    sparc_w(c, rd, sum);
}
JANUS_INLINE void sparc_restore(janus_sparc_cpu_t *c, int rs1, uint64_t op2, int rd) {
    uint64_t sum = sparc_r(c, rs1) + op2;
    c->cwp = (c->cwp + 1u) & 7u;
    sparc_w(c, rd, sum);
}
JANUS_INLINE void sparc_set_add_cc(janus_sparc_cpu_t *c, uint64_t a, uint64_t b, uint64_t r, uint64_t cin) {
    uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b, r32 = (uint32_t)r;
    uint32_t ic = 0;
    if (r32 & 0x80000000u) ic |= SPARC_N;
    if (r32 == 0u) ic |= SPARC_Z;
    if (~(a32 ^ b32) & (a32 ^ r32) & 0x80000000u) ic |= SPARC_V;
    if (((uint64_t)a32 + (uint64_t)b32 + cin) > 0xFFFFFFFFull) ic |= SPARC_C;
    c->icc = ic;
    uint32_t xc = 0;
    if (r & (1ull << 63)) xc |= SPARC_N;
    if (r == 0ull) xc |= SPARC_Z;
    if (~(a ^ b) & (a ^ r) & (1ull << 63)) xc |= SPARC_V;
    if (r < a || (cin && r == a)) xc |= SPARC_C;
    c->xcc = xc;
}
JANUS_INLINE void sparc_set_sub_cc(janus_sparc_cpu_t *c, uint64_t a, uint64_t b, uint64_t r, uint64_t borrow) {
    uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b, r32 = (uint32_t)r;
    uint32_t ic = 0;
    if (r32 & 0x80000000u) ic |= SPARC_N;
    if (r32 == 0u) ic |= SPARC_Z;
    if ((a32 ^ b32) & (a32 ^ r32) & 0x80000000u) ic |= SPARC_V;
    if ((uint64_t)a32 < (uint64_t)b32 + borrow) ic |= SPARC_C;
    c->icc = ic;
    uint32_t xc = 0;
    if (r & (1ull << 63)) xc |= SPARC_N;
    if (r == 0ull) xc |= SPARC_Z;
    if ((a ^ b) & (a ^ r) & (1ull << 63)) xc |= SPARC_V;
    if (a < b || (borrow && a == b)) xc |= SPARC_C;
    c->xcc = xc;
}
JANUS_INLINE void sparc_set_logic_cc(janus_sparc_cpu_t *c, uint64_t r) {
    uint32_t r32 = (uint32_t)r;
    c->icc = ((r32 & 0x80000000u) ? SPARC_N : 0u) | (r32 == 0u ? SPARC_Z : 0u);
    c->xcc = ((r & (1ull << 63)) ? SPARC_N : 0u) | (r == 0ull ? SPARC_Z : 0u);
}
JANUS_INLINE int sparc_cond(uint32_t fl, int cond) {
    int n = (fl & SPARC_N) != 0, z = (fl & SPARC_Z) != 0, v = (fl & SPARC_V) != 0, c = (fl & SPARC_C) != 0;
    switch (cond & 15) {
        case 0:  return 0;                /* bn  */
        case 1:  return z;                /* be  */
        case 2:  return z || (n ^ v);     /* ble */
        case 3:  return (n ^ v);          /* bl  */
        case 4:  return c || z;           /* bleu*/
        case 5:  return c;                /* bcs */
        case 6:  return n;                /* bneg*/
        case 7:  return v;                /* bvs */
        case 8:  return 1;                /* ba  */
        case 9:  return !z;               /* bne */
        case 10: return !(z || (n ^ v));  /* bg  */
        case 11: return !(n ^ v);         /* bge */
        case 12: return !(c || z);        /* bgu */
        case 13: return !c;               /* bcc */
        case 14: return !n;               /* bpos*/
        case 15: return !v;               /* bvc */
    }
    return 0;
}
#endif /* JANUS_NEED_SPARC_RUNTIME */

/* =========================================================================
 * DEC PDP-11 (1970-1979 Research Unix V6/V7) Runtime (strictly #ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_PDP11_RUNTIME
enum {
    PDP11_C = 1u,
    PDP11_V = 2u,
    PDP11_Z = 4u,
    PDP11_N = 8u
};

typedef struct janus_pdp11_cpu janus_pdp11_cpu_t;
typedef void (*janus_pdp11_trap_fn)(janus_pdp11_cpu_t *cpu, uint16_t opcode);
typedef void (*janus_pdp11_import_fn)(janus_pdp11_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_pdp11_cpu {
    uint16_t r[8];         /* R0..R5, R6=SP, R7=PC */
    uint16_t psw;          /* N(8) Z(4) V(2) C(1) */
    janus_bus_t *bus;
    janus_pdp11_trap_fn on_trap;
    janus_pdp11_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint8_t pdp11_r8(janus_pdp11_cpu_t *c, uint16_t addr) {
    return janus_mem_r8(c->bus, (uint32_t)addr);
}
JANUS_INLINE uint16_t pdp11_r16(janus_pdp11_cpu_t *c, uint16_t addr) {
    return janus_mem_r16(c->bus, (uint32_t)(addr & 0xFFFEu));
}
JANUS_INLINE void pdp11_w8(janus_pdp11_cpu_t *c, uint16_t addr, uint8_t v) {
    janus_mem_w8(c->bus, (uint32_t)addr, v);
}
JANUS_INLINE void pdp11_w16(janus_pdp11_cpu_t *c, uint16_t addr, uint16_t v) {
    janus_mem_w16(c->bus, (uint32_t)(addr & 0xFFFEu), v);
}
JANUS_INLINE void pdp11_push(janus_pdp11_cpu_t *c, uint16_t v) {
    c->r[6] = (uint16_t)(c->r[6] - 2u);
    pdp11_w16(c, c->r[6], v);
}
JANUS_INLINE uint16_t pdp11_pop(janus_pdp11_cpu_t *c) {
    uint16_t v = pdp11_r16(c, c->r[6]);
    c->r[6] = (uint16_t)(c->r[6] + 2u);
    return v;
}
JANUS_INLINE void pdp11_set_nz16(janus_pdp11_cpu_t *c, uint16_t v) {
    c->psw = (uint16_t)((c->psw & ~(PDP11_N | PDP11_Z | PDP11_V))
        | ((v & 0x8000u) ? PDP11_N : 0u) | (v == 0u ? PDP11_Z : 0u));
}
JANUS_INLINE void pdp11_set_nz8(janus_pdp11_cpu_t *c, uint8_t v) {
    c->psw = (uint16_t)((c->psw & ~(PDP11_N | PDP11_Z | PDP11_V))
        | ((v & 0x80u) ? PDP11_N : 0u) | (v == 0u ? PDP11_Z : 0u));
}
#endif /* JANUS_NEED_PDP11_RUNTIME */

/* =========================================================================
 * Zilog Z80 (1974 CP/M-80 / MSX / ZX Spectrum) Runtime (strictly #ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_Z80_RUNTIME
enum {
    Z80_C  = 0x01u,
    Z80_N  = 0x02u,
    Z80_PV = 0x04u,
    Z80_H  = 0x10u,
    Z80_Z  = 0x40u,
    Z80_S  = 0x80u
};

typedef struct janus_z80_cpu janus_z80_cpu_t;
typedef void (*janus_z80_bdos_fn)(janus_z80_cpu_t *cpu, uint16_t call_addr);
typedef void (*janus_z80_import_fn)(janus_z80_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_z80_cpu {
    uint8_t a, f, b, c, d, e, h, l;
    uint8_t a2, f2, b2, c2, d2, e2, h2, l2;
    uint16_t ix, iy, sp, pc;
    uint8_t i, r, iff1, iff2, im;
    janus_bus_t *bus;
    janus_z80_bdos_fn on_bdos;
    janus_z80_import_fn on_import;
    int halted;
    uint64_t block_count;
};

JANUS_INLINE uint8_t z80_r8(janus_z80_cpu_t *c, uint16_t addr) {
    return janus_mem_r8(c->bus, (uint32_t)addr);
}
JANUS_INLINE void z80_w8(janus_z80_cpu_t *c, uint16_t addr, uint8_t v) {
    janus_mem_w8(c->bus, (uint32_t)addr, v);
}
JANUS_INLINE uint16_t z80_r16(janus_z80_cpu_t *c, uint16_t addr) {
    uint16_t lo = (uint16_t)z80_r8(c, addr);
    uint16_t hi = (uint16_t)z80_r8(c, (uint16_t)(addr + 1u));
    return (uint16_t)(lo | (hi << 8));
}
JANUS_INLINE void z80_w16(janus_z80_cpu_t *c, uint16_t addr, uint16_t v) {
    z80_w8(c, addr, (uint8_t)(v & 0xFFu));
    z80_w8(c, (uint16_t)(addr + 1u), (uint8_t)(v >> 8));
}
JANUS_INLINE void z80_push16(janus_z80_cpu_t *c, uint16_t v) {
    c->sp = (uint16_t)(c->sp - 2u);
    z80_w16(c, c->sp, v);
}
JANUS_INLINE uint16_t z80_pop16(janus_z80_cpu_t *c) {
    uint16_t v = z80_r16(c, c->sp);
    c->sp = (uint16_t)(c->sp + 2u);
    return v;
}
JANUS_INLINE uint8_t z80_in8(janus_z80_cpu_t *c, uint16_t port) {
    if (c->bus && c->bus->port_in) return (uint8_t)c->bus->port_in(c->bus, port, 1);
    return 0xFFu;
}
JANUS_INLINE void z80_out8(janus_z80_cpu_t *c, uint16_t port, uint8_t v) {
    if (c->bus && c->bus->port_out) c->bus->port_out(c->bus, port, (uint32_t)v, 1);
}
JANUS_INLINE uint8_t z80_parity(uint8_t v) {
    v ^= (uint8_t)(v >> 4);
    v ^= (uint8_t)(v >> 2);
    v ^= (uint8_t)(v >> 1);
    return (v & 1u) ? 0u : (uint8_t)Z80_PV;
}
JANUS_INLINE uint8_t z80_szp(uint8_t v) {
    return (uint8_t)((v & 0x80u) | (v == 0u ? Z80_Z : 0u) | z80_parity(v));
}
JANUS_INLINE void z80_add8(janus_z80_cpu_t *c, uint8_t val, uint8_t cin) {
    uint16_t sum = (uint16_t)c->a + (uint16_t)val + (uint16_t)cin;
    uint8_t res = (uint8_t)sum;
    uint8_t h = (((c->a & 0x0Fu) + (val & 0x0Fu) + cin) > 0x0Fu) ? (uint8_t)Z80_H : 0u;
    uint8_t v = ((~(c->a ^ val) & (c->a ^ res) & 0x80u) != 0u) ? (uint8_t)Z80_PV : 0u;
    c->a = res;
    c->f = (uint8_t)((res & 0x80u) | (res == 0u ? Z80_Z : 0u) | h | v | ((sum > 0xFFu) ? Z80_C : 0u));
}
JANUS_INLINE void z80_sub8(janus_z80_cpu_t *c, uint8_t val, uint8_t bin, int store) {
    int diff = (int)c->a - (int)val - (int)bin;
    uint8_t res = (uint8_t)diff;
    uint8_t h = (((int)(c->a & 0x0Fu) - (int)(val & 0x0Fu) - (int)bin) < 0) ? (uint8_t)Z80_H : 0u;
    uint8_t v = (((c->a ^ val) & (c->a ^ res) & 0x80u) != 0u) ? (uint8_t)Z80_PV : 0u;
    if (store) c->a = res;
    c->f = (uint8_t)((res & 0x80u) | (res == 0u ? Z80_Z : 0u) | h | v | Z80_N | ((diff < 0) ? Z80_C : 0u));
}
JANUS_INLINE uint8_t z80_inc8(janus_z80_cpu_t *c, uint8_t val) {
    uint8_t res = (uint8_t)(val + 1u);
    uint8_t cf = (uint8_t)(c->f & Z80_C);
    uint8_t h = ((val & 0x0Fu) == 0x0Fu) ? (uint8_t)Z80_H : 0u;
    uint8_t v = (val == 0x7Fu) ? (uint8_t)Z80_PV : 0u;
    c->f = (uint8_t)((res & 0x80u) | (res == 0u ? Z80_Z : 0u) | h | v | cf);
    return res;
}
JANUS_INLINE uint8_t z80_dec8(janus_z80_cpu_t *c, uint8_t val) {
    uint8_t res = (uint8_t)(val - 1u);
    uint8_t cf = (uint8_t)(c->f & Z80_C);
    uint8_t h = ((val & 0x0Fu) == 0x00u) ? (uint8_t)Z80_H : 0u;
    uint8_t v = (val == 0x80u) ? (uint8_t)Z80_PV : 0u;
    c->f = (uint8_t)((res & 0x80u) | (res == 0u ? Z80_Z : 0u) | h | v | Z80_N | cf);
    return res;
}
JANUS_INLINE void z80_daa(janus_z80_cpu_t *c) {
    uint8_t a = c->a;
    uint8_t corr = 0u;
    uint8_t cf = (c->f & Z80_C) ? 1u : 0u;
    if ((c->f & Z80_H) || ((a & 0x0Fu) > 9u)) corr |= 0x06u;
    if (cf || (a > 0x99u)) { corr |= 0x60u; cf = 1u; }
    uint8_t res = (c->f & Z80_N) ? (uint8_t)(a - corr) : (uint8_t)(a + corr);
    uint8_t hf = ((a ^ res) & 0x10u) ? (uint8_t)Z80_H : 0u;
    c->a = res;
    c->f = (uint8_t)(z80_szp(res) | hf | (c->f & Z80_N) | (cf ? Z80_C : 0u));
}
#endif /* JANUS_NEED_Z80_RUNTIME */

/* =========================================================================
 * Big-Endian MIPS (SGI IRIX / Linux MIPS BE) Memory Helpers (#ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_MIPS_BE_RUNTIME
static JANUS_NOINLINE uint16_t janus_mips_be_r16(janus_bus_t *bus, uint32_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2); return p ? *(volatile uint16_t *)p : 0; }
    return p ? (uint16_t)(((uint16_t)p[0] << 8) | p[1]) : 0;
}
static JANUS_NOINLINE uint32_t janus_mips_be_r32(janus_bus_t *bus, uint32_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return bus->mmio_read(bus, addr, 4); return p ? *(volatile uint32_t *)p : 0; }
    return p ? (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]) : 0;
}
static JANUS_NOINLINE void janus_mips_be_w16(janus_bus_t *bus, uint32_t addr, uint16_t v) {
    uint32_t fl = 0; uint8_t *p = janus_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 2); return; } if (p) *(volatile uint16_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static JANUS_NOINLINE void janus_mips_be_w32(janus_bus_t *bus, uint32_t addr, uint32_t v) {
    uint32_t fl = 0; uint8_t *p = janus_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 4); return; } if (p) *(volatile uint32_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
#endif /* JANUS_NEED_MIPS_BE_RUNTIME */

/* =========================================================================
 * IBM Mainframe z/Architecture (s390x 64-bit MSB) Runtime (#ifdef-guarded)
 * ========================================================================= */
#ifdef JANUS_NEED_S390X_RUNTIME
typedef struct janus_s390x_bus janus_s390x_bus_t;
typedef uint64_t (*janus_s390x_mmio_read_fn)(janus_s390x_bus_t *bus, uint64_t addr, int width);
typedef void (*janus_s390x_mmio_write_fn)(janus_s390x_bus_t *bus, uint64_t addr, uint64_t val, int width);

typedef struct {
    uint64_t base;
    uint64_t size;
    uint8_t *host;
    uint32_t flags;
} janus_s390x_region_t;

struct janus_s390x_bus {
    janus_s390x_region_t regions[JANUS_MAX_MEM_REGIONS];
    int region_count;
    janus_s390x_mmio_read_fn mmio_read;
    janus_s390x_mmio_write_fn mmio_write;
    void *user_ctx;
    uint32_t fault_count;
    uint32_t trap_count;
};

JANUS_INLINE int janus_s390x_bus_map(janus_s390x_bus_t *bus, uint64_t base, uint64_t size, uint8_t *host, uint32_t flags) {
    if (bus->region_count >= JANUS_MAX_MEM_REGIONS) return -1;
    janus_s390x_region_t *r = &bus->regions[bus->region_count++];
    r->base = base; r->size = size; r->host = host; r->flags = flags;
    return 0;
}

static JANUS_NOINLINE uint8_t *janus_s390x_bus_translate(janus_s390x_bus_t *bus, uint64_t addr, uint64_t width, uint32_t *out_flags) {
    for (int i = 0; i < bus->region_count; ++i) {
        janus_s390x_region_t *r = &bus->regions[i];
        if (addr >= r->base && (addr - r->base) + width <= r->size) {
            if (out_flags) *out_flags = r->flags;
            return r->host ? (r->host + (addr - r->base)) : (uint8_t *)0;
        }
    }
    bus->fault_count++;
    if (out_flags) *out_flags = 0;
    return (uint8_t *)0;
}

/* IBM z/Architecture is Big-Endian */
static JANUS_NOINLINE uint8_t janus_s390x_mem_r8(janus_s390x_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint8_t)bus->mmio_read(bus, addr, 1); return p ? *(volatile uint8_t *)p : 0; }
    return p ? *p : 0;
}
static JANUS_NOINLINE uint16_t janus_s390x_mem_r16(janus_s390x_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint16_t)bus->mmio_read(bus, addr, 2); return p ? *(volatile uint16_t *)p : 0; }
    return p ? (uint16_t)(((uint16_t)p[0] << 8) | p[1]) : 0;
}
static JANUS_NOINLINE uint32_t janus_s390x_mem_r32(janus_s390x_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return (uint32_t)bus->mmio_read(bus, addr, 4); return p ? *(volatile uint32_t *)p : 0; }
    return p ? (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]) : 0;
}
static JANUS_NOINLINE uint64_t janus_s390x_mem_r64(janus_s390x_bus_t *bus, uint64_t addr) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_read) return bus->mmio_read(bus, addr, 8); return p ? *(volatile uint64_t *)p : 0; }
    if (!p) return 0;
    uint64_t r = 0; for (int i = 0; i < 8; ++i) r = (r << 8) | p[i]; return r;
}
static JANUS_NOINLINE void janus_s390x_mem_w8(janus_s390x_bus_t *bus, uint64_t addr, uint8_t v) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 1, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 1); return; } if (p) *(volatile uint8_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return; *p = v;
}
static JANUS_NOINLINE void janus_s390x_mem_w16(janus_s390x_bus_t *bus, uint64_t addr, uint16_t v) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 2, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 2); return; } if (p) *(volatile uint16_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return; p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static JANUS_NOINLINE void janus_s390x_mem_w32(janus_s390x_bus_t *bus, uint64_t addr, uint32_t v) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 4, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 4); return; } if (p) *(volatile uint32_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static JANUS_NOINLINE void janus_s390x_mem_w64(janus_s390x_bus_t *bus, uint64_t addr, uint64_t v) {
    uint32_t fl = 0; uint8_t *p = janus_s390x_bus_translate(bus, addr, 8, &fl);
    if (fl & JANUS_MEM_MMIO) { if (bus->mmio_write) { bus->mmio_write(bus, addr, v, 8); return; } if (p) *(volatile uint64_t *)p = v; return; }
    if (!p || (fl & JANUS_MEM_RO)) return;
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> ((7 - i) * 8));
}

typedef struct janus_s390x_cpu janus_s390x_cpu_t;
typedef void (*janus_s390x_import_fn)(janus_s390x_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_s390x_cpu {
    uint64_t r[16];       /* r0..r15 (r2=ret/arg0, r14=link, r15=stack) */
    uint32_t cc;          /* Condition code 0..3 */
    uint64_t pc;
    janus_s390x_bus_t *bus;
    janus_s390x_import_fn on_import;
    int halted;
    uint64_t block_count;
};
#endif /* JANUS_NEED_S390X_RUNTIME */

#endif /* JANUS_AOT_RUNTIME_H */
'''
