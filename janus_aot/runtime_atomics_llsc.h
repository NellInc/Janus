/* JANUS-AOT Direct C11 Atomics & ABA-Free --strict-llsc Epoch Reservation Table (T045)
 * Apache-2.0 clean-room runtime header; zero em/en dashes.
 */
#ifndef JANUS_RUNTIME_ATOMICS_LLSC_H
#define JANUS_RUNTIME_ATOMICS_LLSC_H

#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>

#if defined(__GNUC__) || defined(__clang__)
#define JANUS_LLSC_UNUSED __attribute__((unused))
#else
#define JANUS_LLSC_UNUSED
#endif

#define JANUS_LLSC_STRIPES 4096u

typedef struct {
    _Alignas(64) atomic_uint lock;
    atomic_ullong            epoch;
    uint8_t                  pad[48];
} janus_llsc_stripe_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(janus_llsc_stripe_t) == 64, "LL/SC stripe must occupy one 64B cacheline");
#endif

typedef struct {
    uint32_t valid;
    uint32_t width;
    uint64_t guest_va;
    uint64_t epoch_lo;
    uint64_t epoch_hi;
    uint64_t observed_lo;
    uint64_t observed_hi;
} janus_llsc_reservation_t;

static JANUS_LLSC_UNUSED janus_llsc_stripe_t g_janus_llsc_table[JANUS_LLSC_STRIPES];

static inline uint32_t janus_llsc_idx(uint64_t guest_va) {
    return (uint32_t)((guest_va >> 6) & (JANUS_LLSC_STRIPES - 1u));
}

static inline void janus_spin_pause(void) {
#if !defined(__wasm__)
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#endif
#endif
}

static inline void janus_stripe_lock(uint32_t idx) {
    while (atomic_exchange_explicit(&g_janus_llsc_table[idx].lock, 1u, memory_order_acquire) != 0u) {
        while (atomic_load_explicit(&g_janus_llsc_table[idx].lock, memory_order_relaxed) != 0u) {
            janus_spin_pause();
        }
    }
}

static inline void janus_stripe_unlock(uint32_t idx) {
    atomic_store_explicit(&g_janus_llsc_table[idx].lock, 0u, memory_order_release);
}

static inline void janus_stripe_lock_pair(uint32_t s0, uint32_t s1) {
    if (s0 == s1) janus_stripe_lock(s0);
    else if (s0 < s1) { janus_stripe_lock(s0); janus_stripe_lock(s1); }
    else { janus_stripe_lock(s1); janus_stripe_lock(s0); }
}

static inline void janus_stripe_unlock_pair(uint32_t s0, uint32_t s1) {
    if (s0 == s1) janus_stripe_unlock(s0);
    else if (s0 < s1) { janus_stripe_unlock(s1); janus_stripe_unlock(s0); }
    else { janus_stripe_unlock(s0); janus_stripe_unlock(s1); }
}

static inline uint32_t janus_atomic_fetch_add32(uint8_t *mem, uint64_t guest_va, uint32_t delta, memory_order ord) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint32_t) *ptr = (_Atomic(uint32_t) *)(void *)&mem[guest_va];
    uint32_t old = atomic_fetch_add_explicit(ptr, delta, ord);
    atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    janus_stripe_unlock(s_idx);
    return old;
}

static inline uint64_t janus_atomic_fetch_add64(uint8_t *mem, uint64_t guest_va, uint64_t delta, memory_order ord) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint64_t) *ptr = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    uint64_t old = atomic_fetch_add_explicit(ptr, delta, ord);
    atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    janus_stripe_unlock(s_idx);
    return old;
}

static inline uint32_t janus_atomic_cas32(
    uint8_t *mem, uint64_t guest_va, uint32_t expected, uint32_t desired,
    memory_order succ_ord, memory_order fail_ord, int *out_swapped
) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint32_t) *ptr = (_Atomic(uint32_t) *)(void *)&mem[guest_va];
    uint32_t cur = expected;
    int ok = atomic_compare_exchange_strong_explicit(ptr, &cur, desired, succ_ord, fail_ord);
    if (ok) atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    janus_stripe_unlock(s_idx);
    if (out_swapped) *out_swapped = ok;
    return cur;
}

static inline void janus_atomic_store32(uint8_t *mem, uint64_t guest_va, uint32_t val, memory_order ord) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint32_t) *ptr = (_Atomic(uint32_t) *)(void *)&mem[guest_va];
    atomic_store_explicit(ptr, val, ord);
    atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    janus_stripe_unlock(s_idx);
}

static inline void janus_atomic_store64(uint8_t *mem, uint64_t guest_va, uint64_t val, memory_order ord) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint64_t) *ptr = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    atomic_store_explicit(ptr, val, ord);
    atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    janus_stripe_unlock(s_idx);
}

static inline uint32_t janus_ll32(janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint32_t) *ptr = (_Atomic(uint32_t) *)(void *)&mem[guest_va];
    uint32_t val = atomic_load_explicit(ptr, memory_order_acquire);
    uint64_t ep = atomic_load_explicit(&g_janus_llsc_table[s_idx].epoch, memory_order_relaxed);
    janus_stripe_unlock(s_idx);
    res->valid = 1u; res->width = 4u; res->guest_va = guest_va;
    res->epoch_lo = ep; res->epoch_hi = ep; res->observed_lo = val; res->observed_hi = 0ULL;
    return val;
}

static inline int janus_sc32(janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va, uint32_t new_val, int strict_epoch) {
    if (!res->valid || res->width != 4u || res->guest_va != guest_va) { res->valid = 0u; return 0; }
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint32_t) *ptr = (_Atomic(uint32_t) *)(void *)&mem[guest_va];
    uint32_t cur = atomic_load_explicit(ptr, memory_order_acquire);
    uint64_t ep = atomic_load_explicit(&g_janus_llsc_table[s_idx].epoch, memory_order_relaxed);
    int epoch_ok = strict_epoch ? (ep == res->epoch_lo) : 1;
    int ok = (epoch_ok && cur == (uint32_t)res->observed_lo);
    if (ok) {
        atomic_store_explicit(ptr, new_val, memory_order_release);
        atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    }
    janus_stripe_unlock(s_idx);
    res->valid = 0u;
    return ok;
}

static inline uint64_t janus_ll64(janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va) {
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint64_t) *ptr = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    uint64_t val = atomic_load_explicit(ptr, memory_order_acquire);
    uint64_t ep = atomic_load_explicit(&g_janus_llsc_table[s_idx].epoch, memory_order_relaxed);
    janus_stripe_unlock(s_idx);
    res->valid = 1u; res->width = 8u; res->guest_va = guest_va;
    res->epoch_lo = ep; res->epoch_hi = ep; res->observed_lo = val; res->observed_hi = 0ULL;
    return val;
}

static inline int janus_sc64(janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va, uint64_t new_val, int strict_epoch) {
    if (!res->valid || res->width != 8u || res->guest_va != guest_va) { res->valid = 0u; return 0; }
    uint32_t s_idx = janus_llsc_idx(guest_va);
    janus_stripe_lock(s_idx);
    _Atomic(uint64_t) *ptr = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    uint64_t cur = atomic_load_explicit(ptr, memory_order_acquire);
    uint64_t ep = atomic_load_explicit(&g_janus_llsc_table[s_idx].epoch, memory_order_relaxed);
    int epoch_ok = strict_epoch ? (ep == res->epoch_lo) : 1;
    int ok = (epoch_ok && cur == res->observed_lo);
    if (ok) {
        atomic_store_explicit(ptr, new_val, memory_order_release);
        atomic_fetch_add_explicit(&g_janus_llsc_table[s_idx].epoch, 1ULL, memory_order_release);
    }
    janus_stripe_unlock(s_idx);
    res->valid = 0u;
    return ok;
}

static inline void janus_ll128(
    janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va, uint64_t *out_lo, uint64_t *out_hi
) {
    uint32_t s0 = janus_llsc_idx(guest_va);
    uint32_t s1 = janus_llsc_idx(guest_va + 8ULL);
    janus_stripe_lock_pair(s0, s1);
    _Atomic(uint64_t) *p0 = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    _Atomic(uint64_t) *p1 = (_Atomic(uint64_t) *)(void *)&mem[guest_va + 8ULL];
    uint64_t v0 = atomic_load_explicit(p0, memory_order_acquire);
    uint64_t v1 = atomic_load_explicit(p1, memory_order_acquire);
    uint64_t e0 = atomic_load_explicit(&g_janus_llsc_table[s0].epoch, memory_order_relaxed);
    uint64_t e1 = atomic_load_explicit(&g_janus_llsc_table[s1].epoch, memory_order_relaxed);
    janus_stripe_unlock_pair(s0, s1);
    res->valid = 1u; res->width = 16u; res->guest_va = guest_va;
    res->epoch_lo = e0; res->epoch_hi = e1; res->observed_lo = v0; res->observed_hi = v1;
    *out_lo = v0; *out_hi = v1;
}

static inline int janus_sc128(
    janus_llsc_reservation_t *res, uint8_t *mem, uint64_t guest_va, uint64_t new_lo, uint64_t new_hi, int strict_epoch
) {
    if (!res->valid || res->width != 16u || res->guest_va != guest_va) { res->valid = 0u; return 0; }
    uint32_t s0 = janus_llsc_idx(guest_va);
    uint32_t s1 = janus_llsc_idx(guest_va + 8ULL);
    janus_stripe_lock_pair(s0, s1);
    _Atomic(uint64_t) *p0 = (_Atomic(uint64_t) *)(void *)&mem[guest_va];
    _Atomic(uint64_t) *p1 = (_Atomic(uint64_t) *)(void *)&mem[guest_va + 8ULL];
    uint64_t c0 = atomic_load_explicit(p0, memory_order_acquire);
    uint64_t c1 = atomic_load_explicit(p1, memory_order_acquire);
    uint64_t e0 = atomic_load_explicit(&g_janus_llsc_table[s0].epoch, memory_order_relaxed);
    uint64_t e1 = atomic_load_explicit(&g_janus_llsc_table[s1].epoch, memory_order_relaxed);
    int ep_ok = strict_epoch ? (e0 == res->epoch_lo && e1 == res->epoch_hi) : 1;
    int ok = (ep_ok && c0 == res->observed_lo && c1 == res->observed_hi);
    if (ok) {
        atomic_store_explicit(p0, new_lo, memory_order_release);
        atomic_store_explicit(p1, new_hi, memory_order_release);
        atomic_fetch_add_explicit(&g_janus_llsc_table[s0].epoch, 1ULL, memory_order_release);
        if (s1 != s0) atomic_fetch_add_explicit(&g_janus_llsc_table[s1].epoch, 1ULL, memory_order_release);
    }
    janus_stripe_unlock_pair(s0, s1);
    res->valid = 0u;
    return ok;
}

#endif /* JANUS_RUNTIME_ATOMICS_LLSC_H */
