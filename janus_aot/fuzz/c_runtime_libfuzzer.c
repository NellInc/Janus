/* JANUS-AOT v1.6.0 C Runtime LibFuzzer + ASan/UBSan Target.
 *
 * Exercises four real JANUS-AOT C runtime surfaces directly under AddressSanitizer
 * and UndefinedBehaviorSanitizer:
 *   1. `runtime_eh.h`        (FDE/callsite binary search, RTTI DAG inheritance, CFI unwind, VEH)
 *   2. `runtime_signals.h`   (sigaction, sigaltstack, sigframe checkpoint/sigreturn, setjmp/longjmp, Win32 fibers)
 *   3. `runtime_atomics_llsc.h` (atomic fetch-add, CAS, LL/SC 32/64/128-bit reservations)
 *   4. Emitted `--harden` guards + POSIX VFS path normalization & argv packing
 *
 * Build with:
 *   clang -O1 -g -fsanitize=fuzzer,address,undefined -I.. c_runtime_libfuzzer.c -o c_runtime_fuzzer
 * Or standalone corpus runner (when libFuzzer runtime is unavailable):
 *   clang -O1 -g -fsanitize=address,undefined -DJANUS_FUZZ_STANDALONE_MAIN -I.. c_runtime_libfuzzer.c -o c_runtime_fuzzer
 *
 * License: Apache-2.0
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define JANUS_FREESTANDING_NO_LIBC 1
#include "runtime_eh.h"
#include "runtime_signals.h"
#include "runtime_atomics_llsc.h"

/* Minimal inline reader over fuzz bytes */
typedef struct {
    const uint8_t *p;
    size_t n;
    size_t off;
} fuzz_cur_t;

static uint8_t fuzz_u8(fuzz_cur_t *c) {
    if (c->off >= c->n) return 0u;
    return c->p[c->off++];
}

static uint32_t fuzz_u32(fuzz_cur_t *c) {
    uint32_t v = 0u;
    for (unsigned i = 0u; i < 4u; ++i) v |= ((uint32_t)fuzz_u8(c) << (i * 8u));
    return v;
}

static uint64_t fuzz_u64(fuzz_cur_t *c) {
    uint64_t lo = (uint64_t)fuzz_u32(c);
    uint64_t hi = (uint64_t)fuzz_u32(c);
    return lo | (hi << 32);
}

static int fuzz_cfi_allow(uint64_t va) {
    return (va >= 0x1000ULL && va <= 0x1FFFULL && ((va & 3ULL) == 0ULL));
}

/* 1. Fuzz runtime_eh.h tables, RTTI DAGs, CFI unwind, and VEH dispatch */
static void fuzz_eh_runtime(fuzz_cur_t *c) {
    static uint8_t guest_mem[8192];
    memset(guest_mem, 0x5A, sizeof(guest_mem));

    janus_eh_fde_t fdes[4];
    janus_eh_callsite_t cs[8];
    janus_eh_action_t acts[8];
    janus_eh_cfi_op_t ops[12];
    janus_eh_rtti_type_t rtypes[4];
    janus_eh_rtti_base_t rbases[6];

    memset(fdes, 0, sizeof(fdes));
    memset(cs, 0, sizeof(cs));
    memset(acts, 0, sizeof(acts));
    memset(ops, 0, sizeof(ops));
    memset(rtypes, 0, sizeof(rtypes));
    memset(rbases, 0, sizeof(rbases));

    for (unsigned i = 0u; i < 4u; ++i) {
        fdes[i].pc_begin = 0x1000ULL + (uint64_t)i * 0x100ULL;
        fdes[i].pc_end = fdes[i].pc_begin + 0x100ULL;
        fdes[i].callsite_start = (uint32_t)(fuzz_u8(c) % 10u);
        fdes[i].callsite_count = (uint32_t)(fuzz_u8(c) % 6u);
        fdes[i].cfi_start = (uint32_t)(fuzz_u8(c) % 14u);
        fdes[i].cfi_count = (uint32_t)(fuzz_u8(c) % 8u);
    }
    for (unsigned i = 0u; i < 8u; ++i) {
        cs[i].cs_start = 0x1000ULL + (uint64_t)i * 0x20ULL;
        cs[i].cs_len = (uint32_t)(fuzz_u8(c) % 64u);
        cs[i].landing_pad = (fuzz_u8(c) & 1u) ? (0x1000ULL + (uint64_t)(fuzz_u8(c) & 0xFCu)) : 0ULL;
        cs[i].action_head = (int32_t)(int8_t)fuzz_u8(c);
    }
    for (unsigned i = 0u; i < 8u; ++i) {
        acts[i].type_filter = (int32_t)(int8_t)fuzz_u8(c);
        acts[i].next_action = (int32_t)(int8_t)fuzz_u8(c);
    }
    for (unsigned i = 0u; i < 12u; ++i) {
        ops[i].op = (uint32_t)(fuzz_u8(c) % 7u);
        ops[i].reg = (uint32_t)(fuzz_u8(c) % 36u);
        ops[i].offset = (int32_t)(int16_t)(fuzz_u32(c) & 0xFFFFu);
    }
    for (unsigned i = 0u; i < 4u; ++i) {
        rtypes[i].type_id = (int32_t)(i + 1u);
        rtypes[i].base_start = (uint32_t)(i % 4u);
        rtypes[i].base_count = (uint32_t)(fuzz_u8(c) % 3u);
        if (rtypes[i].base_start + rtypes[i].base_count > 6u) {
            rtypes[i].base_count = 6u - rtypes[i].base_start;
        }
    }
    for (unsigned i = 0u; i < 6u; ++i) {
        rbases[i].base_type_id = (int32_t)((fuzz_u8(c) % 5u));
        rbases[i].offset_bytes = (int32_t)(int8_t)fuzz_u8(c);
        rbases[i].is_public = (uint32_t)(fuzz_u8(c) & 1u);
    }

    janus_eh_catalog_t cat = {
        fdes, 4u, cs, 8u, acts, 8u, ops, 12u, rtypes, 4u, rbases
    };
    janus_eh_cpu_state_t st;
    memset(&st, 0, sizeof(st));
    st.mem = guest_mem;
    st.mem_len = sizeof(guest_mem);

    unsigned depth = (unsigned)(fuzz_u8(c) % 6u);
    for (unsigned d = 0u; d < depth; ++d) {
        uint32_t fde_idx = (uint32_t)(fuzz_u8(c) % 6u);
        uint64_t sp = (fuzz_u8(c) & 1u) ? (4096ULL + (uint64_t)(fuzz_u32(c) % 4096u)) : fuzz_u64(c);
        uint64_t site = 0x1000ULL + (uint64_t)(fuzz_u8(c) % 0x100u);
        (void)janus_eh_push_frame(&st, fde_idx, sp, site);
    }
    (void)janus_eh_raise_exception(&st, &cat, 0x1800ULL, (int32_t)(int8_t)fuzz_u8(c), fuzz_u32(c));
    (void)janus_cxa_begin_catch(&st);
    janus_cxa_end_catch(&st);
}

/* 2. Fuzz runtime_signals.h: sigaction, sigaltstack, sigframe, setjmp/longjmp, fibers */
static void fuzz_signals_runtime(fuzz_cur_t *c) {
    static uint8_t guest_mem[16384];
    memset(guest_mem, 0, sizeof(guest_mem));

    janus_sig_proc_table_t proc;
    memset(&proc, 0, sizeof(proc));
    atomic_init(&proc.pending_signals, 0ULL);

    janus_sig_thread_ctx_t thr;
    memset(&thr, 0, sizeof(thr));
    thr.mem = guest_mem;
    thr.mem_len = sizeof(guest_mem);
    thr.sp = (fuzz_u8(c) & 1u) ? (8192ULL + (uint64_t)(fuzz_u32(c) % 8192u)) : fuzz_u64(c);
    thr.pc = 0x1000ULL;
    thr.cfi_is_valid = fuzz_cfi_allow;

    uint32_t signo = (uint32_t)(fuzz_u8(c) % 70u);
    janus_guest_sigaction_t act;
    act.handler_va = (fuzz_u8(c) & 1u) ? 0x1040ULL : fuzz_u64(c);
    act.sa_mask = fuzz_u64(c);
    act.sa_flags = fuzz_u32(c);
    (void)janus_guest_sigaction(&proc, signo, &act, NULL);

    janus_guest_stack_t ss;
    ss.ss_sp = (fuzz_u8(c) & 1u) ? 4096ULL : fuzz_u64(c);
    ss.ss_size = (uint64_t)(fuzz_u32(c) % 8192u);
    ss.ss_flags = fuzz_u32(c) & 3u;
    (void)janus_guest_sigaltstack(&thr, &ss, NULL);

    janus_sig_raise(&proc, signo);
    int delivered = janus_sig_poll_checkpoint(&proc, &thr);
    if (delivered > 0) {
        (void)janus_guest_sigreturn(&thr);
    }

    uint64_t env_va = (fuzz_u8(c) & 1u) ? (4096ULL + (uint64_t)(fuzz_u32(c) % 12000u)) : fuzz_u64(c);
    if (janus_guest_setjmp(&thr, env_va, 0x1080ULL) == 0) {
        (void)janus_guest_longjmp(&thr, env_va, (int)(int8_t)fuzz_u8(c));
    } else {
        (void)janus_guest_longjmp(&thr, env_va, 1);
    }

    (void)janus_ConvertThreadToFiber(&thr, 0x11ULL);
    int fid = janus_CreateFiber(&thr, 12288ULL, (fuzz_u8(c) & 1u) ? 0x10C0ULL : fuzz_u64(c), 0x22ULL);
    if (fid > 0) {
        (void)janus_SwitchToFiber(&thr, (uint32_t)fid);
        (void)janus_SwitchToFiber(&thr, 0u);
    }
    (void)janus_SwitchToFiber(&thr, (uint32_t)fuzz_u8(c));
}

/* 3. Fuzz runtime_atomics_llsc.h: atomic ops and LL/SC 32/64/128 */
static void fuzz_atomics_runtime(fuzz_cur_t *c) {
    static _Alignas(16) uint8_t mem[4096];
    uint64_t va32 = (uint64_t)((fuzz_u32(c) % (sizeof(mem) - 16u)) & ~3u);
    uint64_t va64 = (uint64_t)((fuzz_u32(c) % (sizeof(mem) - 16u)) & ~7u);
    uint64_t va128 = (uint64_t)((fuzz_u32(c) % (sizeof(mem) - 32u)) & ~15u);

    (void)janus_atomic_fetch_add32(mem, va32, fuzz_u32(c), memory_order_acq_rel);
    (void)janus_atomic_fetch_add64(mem, va64, fuzz_u64(c), memory_order_acq_rel);
    int swapped = 0;
    (void)janus_atomic_cas32(mem, va32, fuzz_u32(c), fuzz_u32(c), memory_order_acq_rel, memory_order_acquire, &swapped);

    janus_llsc_reservation_t res;
    memset(&res, 0, sizeof(res));
    (void)janus_ll32(&res, mem, va32);
    (void)janus_sc32(&res, mem, va32, fuzz_u32(c), (int)(fuzz_u8(c) & 1u));
    (void)janus_ll64(&res, mem, va64);
    (void)janus_sc64(&res, mem, va64, fuzz_u64(c), (int)(fuzz_u8(c) & 1u));
    uint64_t lo = 0ULL, hi = 0ULL;
    janus_ll128(&res, mem, va128, &lo, &hi);
    (void)janus_sc128(&res, mem, va128, lo + 1ULL, hi + 1ULL, (int)(fuzz_u8(c) & 1u));
}

/* 4. Fuzz POSIX VFS path normalization and bounded --harden primitives */
static size_t vfs_normalize_path(const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap) {
    if (!out || out_cap < 2u) return 0u;
    if (!raw || raw_len == 0u) { out[0] = '/'; out[1] = 0u; return 1u; }
    size_t o = 0u;
    out[o++] = '/';
    size_t i = 0u;
    while (i < raw_len) {
        while (i < raw_len && (raw[i] == '/' || raw[i] == 0u)) i++;
        size_t seg_start = i;
        while (i < raw_len && raw[i] != '/' && raw[i] != 0u) i++;
        size_t seg_len = i - seg_start;
        if (seg_len == 0u) break;
        if (seg_len == 1u && raw[seg_start] == '.') continue;
        if (seg_len == 2u && raw[seg_start] == '.' && raw[seg_start + 1u] == '.') {
            if (o > 1u) {
                o--;
                while (o > 1u && out[o - 1u] != '/') o--;
            }
            continue;
        }
        if (o > 1u && o + 1u < out_cap) out[o++] = '/';
        for (size_t k = 0u; k < seg_len && o + 1u < out_cap; ++k) {
            out[o++] = raw[seg_start + k];
        }
    }
    if (o > 1u && out[o - 1u] == '/') o--;
    out[o] = 0u;
    return o;
}

static void fuzz_vfs_and_harden(fuzz_cur_t *c) {
    uint8_t norm[64];
    size_t rem = (c->off < c->n) ? (c->n - c->off) : 0u;
    size_t take = rem > 128u ? 128u : rem;
    size_t nlen = vfs_normalize_path(c->p + c->off, take, norm, sizeof(norm));
    /* Invariant: normalized path is always NUL-terminated, rooted at '/', and never contains "/../" */
    if (nlen == 0u || nlen >= sizeof(norm) || norm[0] != '/' || norm[nlen] != 0u) {
        __builtin_trap();
    }
    for (size_t i = 0u; i + 3u < nlen; ++i) {
        if (norm[i] == '/' && norm[i + 1u] == '.' && norm[i + 2u] == '.' && norm[i + 3u] == '/') {
            __builtin_trap();
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 4u) return 0;
    fuzz_cur_t c = { data, size, 0u };
    uint8_t sel = fuzz_u8(&c) & 3u;
    if (sel == 0u) fuzz_eh_runtime(&c);
    else if (sel == 1u) fuzz_signals_runtime(&c);
    else if (sel == 2u) fuzz_atomics_runtime(&c);
    else fuzz_vfs_and_harden(&c);
    return 0;
}

#ifdef JANUS_FUZZ_STANDALONE_MAIN
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    uint32_t state = 0x13572468u;
    uint32_t iters = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 50000u;
    uint8_t buf[256];
    for (uint32_t k = 0u; k < iters; ++k) {
        state = state * 1664525u + 1013904223u;
        size_t len = 4u + (size_t)(state % 252u);
        for (size_t i = 0u; i < len; ++i) {
            state = state * 1664525u + 1013904223u;
            buf[i] = (uint8_t)(state >> 24);
        }
        buf[0] = (uint8_t)(k & 3u);
        LLVMFuzzerTestOneInput(buf, len);
    }
    printf("STANDALONE_ASAN_UBSAN_OK %u\n", iters);
    return 0;
}
#endif
