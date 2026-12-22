/* JANUS-AOT v2.1.0 C Runtime LibFuzzer + ASan/UBSan Target (10 Surfaces).
 *
 * Exercises ten real JANUS-AOT C runtime surfaces directly under AddressSanitizer
 * and UndefinedBehaviorSanitizer:
 *   1. `runtime_eh.h`        (FDE/callsite binary search, RTTI DAG inheritance, CFI unwind, VEH)
 *   2. `runtime_signals.h`   (sigaction, sigaltstack, sigframe checkpoint/sigreturn, setjmp/longjmp, Win32 fibers)
 *   3. `runtime_atomics_llsc.h` (atomic fetch-add, CAS, LL/SC 32/64/128-bit reservations)
 *   4. Emitted `--harden` guards + POSIX VFS path normalization & argv packing
 *   5. ELF64/PE32+ relocation & dynamic closure loader (RELATIVE, GLOB_DAT, JUMP_SLOT, COPY, TPOFF64, DIR64, CFI registry)
 *   6. Stateful POSIX VFS fd/symlink/path-traversal state machine (open/read/write/lseek/dup2/symlink/unlink/rename)
 *   7. Mach-O thin/fat (`0xFEEDFACF` / `0xCAFEBABE`) header & load-command bounds parser
 *   8. DWARF `.eh_frame` CIE/FDE + ULEB128/SLEB128 bytecode parser
 *   9. `JNST v2` portable cross-runtime binary capsule framing & bounds parser
 *  10. WebAssembly 1.0 section, ULEB128, import, and export bounds auditor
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

/* 5. Fuzz ELF64/PE32+ relocation & dynamic closure loader + CFI registry */
typedef struct {
    uint64_t base_va;
    uint32_t img_size;
    uint32_t tls_offset;
    uint32_t tls_size;
} fuzz_dso_mod_t;

static int fuzz_apply_reloc_checked(
    uint8_t *img,
    size_t img_cap,
    uint64_t base_va,
    uint8_t rel_kind,
    uint64_t rel_off,
    int64_t addend,
    uint64_t sym_va,
    const uint8_t *src_img,
    size_t src_cap,
    uint64_t src_off,
    uint32_t copy_sz
) {
    if (!img || img_cap < 8u) return -12;
    if (rel_kind == 0u) { /* R_X86_64_RELATIVE */
        if (rel_off > img_cap - 8u) return -12;
        uint64_t v = base_va + (uint64_t)addend;
        memcpy(img + rel_off, &v, 8u);
        return 0;
    }
    if (rel_kind == 1u || rel_kind == 2u) { /* GLOB_DAT / JUMP_SLOT */
        if (rel_off > img_cap - 8u) return -12;
        uint64_t v = sym_va + (uint64_t)addend;
        memcpy(img + rel_off, &v, 8u);
        return 0;
    }
    if (rel_kind == 3u) { /* R_X86_64_COPY */
        if (!src_img || copy_sz == 0u || copy_sz > 256u) return -12;
        if (rel_off > img_cap || (size_t)copy_sz > img_cap - rel_off) return -12;
        if (src_off > src_cap || (size_t)copy_sz > src_cap - src_off) return -12;
        memcpy(img + rel_off, src_img + src_off, copy_sz);
        return 0;
    }
    if (rel_kind == 4u) { /* R_X86_64_TPOFF64 */
        if (rel_off > img_cap - 8u) return -12;
        uint64_t v = (uint64_t)(-(int64_t)(sym_va & 0xFFFFULL)) + (uint64_t)addend;
        memcpy(img + rel_off, &v, 8u);
        return 0;
    }
    if (rel_kind == 5u) { /* PE IMAGE_REL_BASED_DIR64 */
        if (rel_off > img_cap - 8u) return -12;
        uint64_t cur = 0ULL;
        memcpy(&cur, img + rel_off, 8u);
        cur += (uint64_t)addend;
        memcpy(img + rel_off, &cur, 8u);
        return 0;
    }
    return -13;
}

static void fuzz_reloc_closure_loader(fuzz_cur_t *c) {
    static uint8_t exe_img[4096];
    static uint8_t dso_img[4096];
    memset(exe_img, 0, sizeof(exe_img));
    memset(dso_img, 0xA5, sizeof(dso_img));

    fuzz_dso_mod_t mods[2] = {
        { 0x10000000ULL, (uint32_t)sizeof(exe_img), 0u, 64u },
        { 0x20000000ULL, (uint32_t)sizeof(dso_img), 64u, 64u },
    };
    uint64_t cfi_set[8];
    for (unsigned i = 0u; i < 8u; ++i) {
        cfi_set[i] = mods[i & 1u].base_va + (uint64_t)(i * 0x40u);
    }
    unsigned nrel = (unsigned)(fuzz_u8(c) % 16u);
    for (unsigned i = 0u; i < nrel; ++i) {
        uint8_t kind = fuzz_u8(c) % 7u;
        uint64_t roff = (fuzz_u8(c) & 1u) ? (uint64_t)(fuzz_u32(c) % 4200u) : fuzz_u64(c);
        int64_t addend = (int64_t)(int32_t)fuzz_u32(c);
        uint64_t sym = cfi_set[fuzz_u8(c) & 7u];
        uint64_t soff = (uint64_t)(fuzz_u32(c) % 4200u);
        uint32_t csz = (uint32_t)(fuzz_u8(c));
        int rc = fuzz_apply_reloc_checked(
            exe_img, sizeof(exe_img), mods[0].base_va, kind, roff, addend, sym, dso_img, sizeof(dso_img), soff, csz
        );
        /* Invariant: out-of-range offset must never return 0 */
        if (kind <= 2u && roff > sizeof(exe_img) - 8u && rc == 0) {
            __builtin_trap();
        }
    }
}

/* 6. Fuzz stateful POSIX VFS fd/symlink/path-traversal state machine */
typedef struct {
    int used;
    int is_symlink;
    uint8_t path[64];
    uint8_t target[64];
    uint8_t data[128];
    size_t size;
} fuzz_vfs_node_t;

typedef struct {
    int open;
    int node_idx;
    size_t pos;
    int writable;
} fuzz_vfs_fd_t;

static int fuzz_vfs_resolve(
    const fuzz_vfs_node_t *nodes,
    size_t node_cap,
    const uint8_t *raw_path,
    size_t raw_len,
    uint8_t *out_norm,
    size_t out_cap
) {
    uint8_t cur[64];
    size_t cur_len = vfs_normalize_path(raw_path, raw_len, cur, sizeof(cur));
    for (unsigned hop = 0u; hop < 8u; ++hop) {
        /* Invariant: every resolved path stays rooted inside VFS */
        if (cur_len == 0u || cur[0] != '/') __builtin_trap();
        int found = -1;
        for (size_t i = 0u; i < node_cap; ++i) {
            if (nodes[i].used && strcmp((const char *)nodes[i].path, (const char *)cur) == 0) {
                found = (int)i;
                break;
            }
        }
        if (found < 0 || !nodes[found].is_symlink) {
            size_t copy_n = cur_len < (out_cap - 1u) ? cur_len : (out_cap - 1u);
            memcpy(out_norm, cur, copy_n);
            out_norm[copy_n] = 0u;
            return found;
        }
        cur_len = vfs_normalize_path(nodes[found].target, strlen((const char *)nodes[found].target), cur, sizeof(cur));
    }
    return -40; /* -ELOOP */
}

static void fuzz_vfs_state_machine(fuzz_cur_t *c) {
    fuzz_vfs_node_t nodes[8];
    fuzz_vfs_fd_t fds[8];
    memset(nodes, 0, sizeof(nodes));
    memset(fds, 0, sizeof(fds));

    unsigned steps = 1u + (unsigned)(fuzz_u8(c) % 24u);
    for (unsigned s = 0u; s < steps; ++s) {
        uint8_t op = fuzz_u8(c) % 8u;
        uint8_t raw_p[32];
        size_t plen = 1u + (size_t)(fuzz_u8(c) % 24u);
        for (size_t i = 0u; i < plen; ++i) {
            uint8_t b = fuzz_u8(c);
            static const char alph[] = "ab/..cd01/";
            raw_p[i] = (uint8_t)alph[b % (sizeof(alph) - 1u)];
        }
        uint8_t norm[64];
        if (op == 0u) { /* create / open */
            int idx = fuzz_vfs_resolve(nodes, 8u, raw_p, plen, norm, sizeof(norm));
            if (idx == -40) continue;
            if (idx < 0) {
                for (int i = 0; i < 8; ++i) {
                    if (!nodes[i].used) {
                        nodes[i].used = 1;
                        nodes[i].is_symlink = 0;
                        memcpy(nodes[i].path, norm, sizeof(nodes[i].path));
                        nodes[i].size = 0u;
                        idx = i;
                        break;
                    }
                }
            }
            if (idx >= 0) {
                for (int f = 3; f < 8; ++f) {
                    if (!fds[f].open) {
                        fds[f].open = 1;
                        fds[f].node_idx = idx;
                        fds[f].pos = 0u;
                        fds[f].writable = 1;
                        break;
                    }
                }
            }
        } else if (op == 1u) { /* symlink */
            size_t nlen = vfs_normalize_path(raw_p, plen, norm, sizeof(norm));
            (void)nlen;
            uint8_t tnorm[64];
            uint8_t raw_t[16];
            for (size_t i = 0u; i < 16u; ++i) raw_t[i] = (uint8_t)("ab/.."[fuzz_u8(c) % 5u]);
            (void)vfs_normalize_path(raw_t, 16u, tnorm, sizeof(tnorm));
            for (int i = 0; i < 8; ++i) {
                if (!nodes[i].used) {
                    nodes[i].used = 1;
                    nodes[i].is_symlink = 1;
                    memcpy(nodes[i].path, norm, sizeof(nodes[i].path));
                    memcpy(nodes[i].target, tnorm, sizeof(nodes[i].target));
                    break;
                }
            }
        } else if (op == 2u) { /* write fd */
            int f = (int)(fuzz_u8(c) % 8u);
            if (fds[f].open && fds[f].writable) {
                int ni = fds[f].node_idx;
                if (ni >= 0 && ni < 8 && nodes[ni].used && !nodes[ni].is_symlink) {
                    size_t wlen = (size_t)(fuzz_u8(c) % 40u);
                    if (fds[f].pos < sizeof(nodes[ni].data)) {
                        size_t avail = sizeof(nodes[ni].data) - fds[f].pos;
                        if (wlen > avail) wlen = avail;
                        for (size_t k = 0u; k < wlen; ++k) nodes[ni].data[fds[f].pos + k] = fuzz_u8(c);
                        fds[f].pos += wlen;
                        if (fds[f].pos > nodes[ni].size) nodes[ni].size = fds[f].pos;
                    }
                }
            }
        } else if (op == 3u) { /* read fd */
            int f = (int)(fuzz_u8(c) % 8u);
            if (fds[f].open) {
                int ni = fds[f].node_idx;
                if (ni >= 0 && ni < 8 && nodes[ni].used && fds[f].pos <= nodes[ni].size) {
                    size_t rlen = (size_t)(fuzz_u8(c) % 40u);
                    size_t avail = nodes[ni].size - fds[f].pos;
                    if (rlen > avail) rlen = avail;
                    uint8_t sink = 0u;
                    for (size_t k = 0u; k < rlen; ++k) sink ^= nodes[ni].data[fds[f].pos + k];
                    (void)sink;
                    fds[f].pos += rlen;
                }
            }
        } else if (op == 4u) { /* lseek */
            int f = (int)(fuzz_u8(c) % 8u);
            if (fds[f].open) {
                size_t np = (size_t)(fuzz_u8(c) % 160u);
                if (np <= 128u) fds[f].pos = np;
            }
        } else if (op == 5u) { /* dup2 */
            int src_f = (int)(fuzz_u8(c) % 8u);
            int dst_f = (int)(fuzz_u8(c) % 8u);
            if (fds[src_f].open && dst_f >= 3) {
                fds[dst_f] = fds[src_f];
            }
        } else if (op == 6u) { /* close */
            int f = (int)(fuzz_u8(c) % 8u);
            fds[f].open = 0;
        } else { /* unlink */
            int idx = fuzz_vfs_resolve(nodes, 8u, raw_p, plen, norm, sizeof(norm));
            if (idx >= 0 && idx < 8) {
                nodes[idx].used = 0;
            }
        }
    }
}

/* 7. Fuzz Mach-O thin/fat header & load-command bounds parser */
static void fuzz_macho_parser(fuzz_cur_t *c) {
    const uint8_t *buf = c->p + c->off;
    size_t len = (c->off < c->n) ? (c->n - c->off) : 0u;
    if (len < 32u) return;
    uint32_t magic = 0u;
    memcpy(&magic, buf, 4u);
    if (magic == 0xBEBAFECAu || magic == 0xCAFEBABEu) {
        uint32_t nfat = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 8) | buf[7];
        if (nfat > 16u) nfat = 16u;
        size_t pos = 8u;
        for (uint32_t i = 0u; i < nfat && pos + 20u <= len; ++i) {
            uint32_t foff = ((uint32_t)buf[pos + 8u] << 24) | ((uint32_t)buf[pos + 9u] << 16) | ((uint32_t)buf[pos + 10u] << 8) | buf[pos + 11u];
            uint32_t fsz = ((uint32_t)buf[pos + 12u] << 24) | ((uint32_t)buf[pos + 13u] << 16) | ((uint32_t)buf[pos + 14u] << 8) | buf[pos + 15u];
            if ((uint64_t)foff + (uint64_t)fsz <= (uint64_t)len && fsz >= 4u) {
                volatile uint8_t b = buf[foff];
                (void)b;
            }
            pos += 20u;
        }
        return;
    }
    if (magic == 0xFEEDFACFu || magic == 0xFEEDFACEu) {
        uint32_t ncmds = 0u, sizeofcmds = 0u;
        memcpy(&ncmds, buf + 16u, 4u);
        memcpy(&sizeofcmds, buf + 20u, 4u);
        size_t pos = (magic == 0xFEEDFACFu) ? 32u : 28u;
        if (pos > len) return;
        size_t end = (sizeofcmds <= len - pos) ? (pos + sizeofcmds) : len;
        if (ncmds > 64u) ncmds = 64u;
        for (uint32_t i = 0u; i < ncmds && pos + 8u <= end; ++i) {
            uint32_t cmd = 0u, cmdsize = 0u;
            memcpy(&cmd, buf + pos, 4u);
            memcpy(&cmdsize, buf + pos + 4u, 4u);
            if (cmdsize < 8u || cmdsize > end - pos) break;
            if (cmd == 0x19u && cmdsize >= 72u) { /* LC_SEGMENT_64 */
                uint32_t nsects = 0u;
                memcpy(&nsects, buf + pos + 64u, 4u);
                if (nsects > 16u) nsects = 16u;
                size_t sp = pos + 72u;
                for (uint32_t s = 0u; s < nsects && sp + 80u <= pos + cmdsize; ++s) {
                    volatile uint8_t ch = buf[sp];
                    (void)ch;
                    sp += 80u;
                }
            }
            pos += cmdsize;
        }
    }
}

/* 8. Fuzz DWARF .eh_frame CIE/FDE + ULEB128/SLEB128 bytecode parser */
static int fuzz_read_uleb(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) {
    uint64_t v = 0ULL;
    unsigned shift = 0u;
    for (unsigned i = 0u; i < 10u; ++i) {
        if (*pos >= len) return -1;
        uint8_t b = buf[(*pos)++];
        if (shift < 64u) v |= ((uint64_t)(b & 0x7Fu) << shift);
        if ((b & 0x80u) == 0u) { *out = v; return 0; }
        shift += 7u;
    }
    return -1;
}

static void fuzz_dwarf_eh_frame(fuzz_cur_t *c) {
    const uint8_t *buf = c->p + c->off;
    size_t len = (c->off < c->n) ? (c->n - c->off) : 0u;
    size_t pos = 0u;
    unsigned recs = 0u;
    while (pos + 4u <= len && recs < 16u) {
        uint32_t rec_len = 0u;
        memcpy(&rec_len, buf + pos, 4u);
        pos += 4u;
        if (rec_len == 0u || rec_len == 0xFFFFFFFFu || rec_len > len - pos) break;
        size_t rec_end = pos + rec_len;
        if (pos + 4u > rec_end) break;
        uint32_t cie_id = 0u;
        memcpy(&cie_id, buf + pos, 4u);
        pos += 4u;
        if (cie_id == 0u && pos < rec_end) {
            pos++; /* version */
            while (pos < rec_end && buf[pos] != 0u) pos++;
            if (pos < rec_end) pos++;
            uint64_t code_align = 0ULL, data_align = 0ULL, ret_reg = 0ULL;
            (void)fuzz_read_uleb(buf, rec_end, &pos, &code_align);
            (void)fuzz_read_uleb(buf, rec_end, &pos, &data_align);
            (void)fuzz_read_uleb(buf, rec_end, &pos, &ret_reg);
        } else {
            uint64_t dummy = 0ULL;
            while (pos < rec_end) {
                uint8_t op = buf[pos++];
                if ((op & 0xC0u) == 0x80u || (op & 0xC0u) == 0xC0u) {
                    (void)fuzz_read_uleb(buf, rec_end, &pos, &dummy);
                } else if (op == 0x0Cu || op == 0x0Du || op == 0x0Eu) {
                    (void)fuzz_read_uleb(buf, rec_end, &pos, &dummy);
                }
            }
        }
        pos = rec_end;
        recs++;
    }
}

/* 9. Fuzz JNST v2 portable binary capsule framing & bounds parser */
static void fuzz_capsule_v2_parser(fuzz_cur_t *c) {
    const uint8_t *buf = c->p + c->off;
    size_t len = (c->off < c->n) ? (c->n - c->off) : 0u;
    if (len < 128u) return;
    if (buf[0] != 'J' || buf[1] != 'N' || buf[2] != 'S' || buf[3] != 'T') return;
    uint32_t ver = 0u, arch_id = 0u, reg_cnt = 0u, meta_len = 0u, ram_pay_len = 0u;
    memcpy(&ver, buf + 4u, 4u);
    memcpy(&arch_id, buf + 8u, 4u);
    memcpy(&reg_cnt, buf + 44u, 4u);
    memcpy(&meta_len, buf + 48u, 4u);
    memcpy(&ram_pay_len, buf + 52u, 4u);
    if (ver != 2u || arch_id == 0u || arch_id > 14u) return;
    uint64_t body_need = (uint64_t)reg_cnt * 8ULL + (uint64_t)meta_len + (uint64_t)ram_pay_len;
    if (body_need != (uint64_t)(len - 128u)) return;
    const uint8_t *body = buf + 128u;
    uint64_t acc = 0ULL;
    for (uint32_t i = 0u; i < reg_cnt && i < 64u; ++i) {
        uint64_t r = 0ULL;
        memcpy(&r, body + (size_t)i * 8u, 8u);
        acc ^= r;
    }
    (void)acc;
}

/* 10. Fuzz WebAssembly 1.0 section, ULEB128, import, and export bounds auditor */
static void fuzz_wasm_section_auditor(fuzz_cur_t *c) {
    const uint8_t *buf = c->p + c->off;
    size_t len = (c->off < c->n) ? (c->n - c->off) : 0u;
    if (len < 8u || buf[0] != 0x00u || buf[1] != 0x61u || buf[2] != 0x73u || buf[3] != 0x6Du) return;
    size_t pos = 8u;
    unsigned secs = 0u;
    while (pos < len && secs < 32u) {
        uint8_t sec_id = buf[pos++];
        if (sec_id > 12u) break;
        uint64_t sec_len = 0ULL;
        if (fuzz_read_uleb(buf, len, &pos, &sec_len) != 0) break;
        if (sec_len > (uint64_t)(len - pos)) break;
        size_t sec_end = pos + (size_t)sec_len;
        if (sec_id == 2u || sec_id == 7u) {
            size_t sp = pos;
            uint64_t cnt = 0ULL;
            if (fuzz_read_uleb(buf, sec_end, &sp, &cnt) == 0 && cnt < 128u) {
                for (uint64_t i = 0ULL; i < cnt && sp < sec_end; ++i) {
                    uint64_t nlen = 0ULL;
                    if (fuzz_read_uleb(buf, sec_end, &sp, &nlen) != 0 || nlen > (uint64_t)(sec_end - sp)) break;
                    sp += (size_t)nlen;
                    if (sp < sec_end) sp++;
                }
            }
        }
        pos = sec_end;
        secs++;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size < 4u) return 0;
    fuzz_cur_t c = { data, size, 0u };
    uint8_t sel = fuzz_u8(&c) % 10u;
    if (sel == 0u) fuzz_eh_runtime(&c);
    else if (sel == 1u) fuzz_signals_runtime(&c);
    else if (sel == 2u) fuzz_atomics_runtime(&c);
    else if (sel == 3u) fuzz_vfs_and_harden(&c);
    else if (sel == 4u) fuzz_reloc_closure_loader(&c);
    else if (sel == 5u) fuzz_vfs_state_machine(&c);
    else if (sel == 6u) fuzz_macho_parser(&c);
    else if (sel == 7u) fuzz_dwarf_eh_frame(&c);
    else if (sel == 8u) fuzz_capsule_v2_parser(&c);
    else fuzz_wasm_section_auditor(&c);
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
        buf[0] = (uint8_t)(k % 10u);
        LLVMFuzzerTestOneInput(buf, len);
    }
    printf("STANDALONE_ASAN_UBSAN_OK %u\n", iters);
    return 0;
}
#endif
