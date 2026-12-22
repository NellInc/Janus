/* JANUS-AOT v2.1.0 Header-Only Embeddable C11 / C++17 Host Runtime SDK (`janus_embed.h`)
 *
 * Embeds hardened JANUS-AOT lifted modules cleanly into any C/C++ application with:
 *   - Stack canary framing (-11)
 *   - Checked guest arena read/write bounds (-12)
 *   - Forward-edge CFI target verification (-13)
 *   - MMIO aperture & 64-bit wraparound validation (-14)
 *   - Bounded execution step-budget tripwire (-15)
 *   - Portable JNST v2 binary capsule header validator
 *
 * Clean-room Apache-2.0 implementation; zero external dependencies.
 */
#ifndef JANUS_EMBED_H
#define JANUS_EMBED_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define JANUS_EMBED_API_VERSION 0x00020100u

#define JANUS_EMBED_OK             0
#define JANUS_EMBED_ERR_CANARY   (-11)
#define JANUS_EMBED_ERR_OOB      (-12)
#define JANUS_EMBED_ERR_CFI      (-13)
#define JANUS_EMBED_ERR_MMIO     (-14)
#define JANUS_EMBED_ERR_FUEL     (-15)
#define JANUS_EMBED_ERR_CAPSULE  (-16)

#define JANUS_EMBED_CANARY_HEAD 0x5A5AA5A5C33C3CC3ULL
#define JANUS_EMBED_CANARY_TAIL 0xA5A55A5A3CC3C33CULL

typedef struct JanusEmbedArena {
    uint8_t *ram;
    uint64_t ram_base_va;
    size_t   ram_size;
    uint64_t mmio_min_va;
    uint64_t mmio_max_va;
} JanusEmbedArena;

typedef struct JanusEmbedSandbox {
    uint64_t canary_head;
    uint64_t steps;
    uint64_t max_steps;
    int32_t  last_error;
    uint32_t reserved;
    JanusEmbedArena arena;
    const uint64_t *cfi_targets; /* sorted ascending */
    size_t   cfi_count;
    uint64_t canary_tail;
} JanusEmbedSandbox;

static inline void janus_embed_init(
    JanusEmbedSandbox *sb,
    uint8_t *ram,
    uint64_t ram_base_va,
    size_t ram_size,
    uint64_t max_steps,
    const uint64_t *sorted_cfi_targets,
    size_t cfi_count
) {
    memset(sb, 0, sizeof(*sb));
    sb->canary_head = JANUS_EMBED_CANARY_HEAD;
    sb->canary_tail = JANUS_EMBED_CANARY_TAIL;
    sb->max_steps = max_steps;
    sb->arena.ram = ram;
    sb->arena.ram_base_va = ram_base_va;
    sb->arena.ram_size = ram_size;
    sb->cfi_targets = sorted_cfi_targets;
    sb->cfi_count = cfi_count;
}

static inline int janus_embed_check_canary(JanusEmbedSandbox *sb) {
    if (!sb || sb->canary_head != JANUS_EMBED_CANARY_HEAD || sb->canary_tail != JANUS_EMBED_CANARY_TAIL) {
        if (sb) sb->last_error = JANUS_EMBED_ERR_CANARY;
        return JANUS_EMBED_ERR_CANARY;
    }
    return JANUS_EMBED_OK;
}

static inline int janus_embed_step(JanusEmbedSandbox *sb) {
    int c = janus_embed_check_canary(sb);
    if (c != JANUS_EMBED_OK) return c;
    if (sb->steps >= sb->max_steps) {
        sb->last_error = JANUS_EMBED_ERR_FUEL;
        return JANUS_EMBED_ERR_FUEL;
    }
    sb->steps += 1ULL;
    return JANUS_EMBED_OK;
}

static inline int janus_embed_check_cfi(JanusEmbedSandbox *sb, uint64_t target_va) {
    size_t lo = 0, hi = sb ? sb->cfi_count : 0;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint64_t v = sb->cfi_targets[mid];
        if (v == target_va) return JANUS_EMBED_OK;
        if (v < target_va) lo = mid + 1u;
        else hi = mid;
    }
    if (sb) sb->last_error = JANUS_EMBED_ERR_CFI;
    return JANUS_EMBED_ERR_CFI;
}

static inline int janus_embed_check_mmio(JanusEmbedSandbox *sb, uint64_t va, uint32_t size) {
    if (!sb || size == 0u) {
        if (sb) sb->last_error = JANUS_EMBED_ERR_MMIO;
        return JANUS_EMBED_ERR_MMIO;
    }
    uint64_t end = va + (uint64_t)(size - 1u);
    if (end < va || va < sb->arena.mmio_min_va || end > sb->arena.mmio_max_va) {
        sb->last_error = JANUS_EMBED_ERR_MMIO;
        return JANUS_EMBED_ERR_MMIO;
    }
    return JANUS_EMBED_OK;
}

static inline int janus_embed_mem_write(JanusEmbedSandbox *sb, uint64_t va, const void *src, size_t len) {
    int c = janus_embed_check_canary(sb);
    if (c != JANUS_EMBED_OK) return c;
    if (!sb->arena.ram || (!src && len > 0u) || va < sb->arena.ram_base_va) {
        sb->last_error = JANUS_EMBED_ERR_OOB;
        return JANUS_EMBED_ERR_OOB;
    }
    uint64_t off = va - sb->arena.ram_base_va;
    if (off > (uint64_t)sb->arena.ram_size || len > sb->arena.ram_size - (size_t)off) {
        sb->last_error = JANUS_EMBED_ERR_OOB;
        return JANUS_EMBED_ERR_OOB;
    }
    if (len > 0u) memcpy(sb->arena.ram + (size_t)off, src, len);
    return JANUS_EMBED_OK;
}

static inline int janus_embed_mem_read(JanusEmbedSandbox *sb, uint64_t va, void *dst, size_t len) {
    int c = janus_embed_check_canary(sb);
    if (c != JANUS_EMBED_OK) return c;
    if (!sb->arena.ram || (!dst && len > 0u) || va < sb->arena.ram_base_va) {
        sb->last_error = JANUS_EMBED_ERR_OOB;
        return JANUS_EMBED_ERR_OOB;
    }
    uint64_t off = va - sb->arena.ram_base_va;
    if (off > (uint64_t)sb->arena.ram_size || len > sb->arena.ram_size - (size_t)off) {
        sb->last_error = JANUS_EMBED_ERR_OOB;
        return JANUS_EMBED_ERR_OOB;
    }
    if (len > 0u) memcpy(dst, sb->arena.ram + (size_t)off, len);
    return JANUS_EMBED_OK;
}

static inline uint32_t janus_embed_r32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int janus_embed_validate_capsule_header(const uint8_t *buf, size_t len, uint32_t *out_arch_id) {
    if (!buf || len < 128u) return JANUS_EMBED_ERR_CAPSULE;
    if (buf[0] != 'J' || buf[1] != 'N' || buf[2] != 'S' || buf[3] != 'T') return JANUS_EMBED_ERR_CAPSULE;
    uint32_t ver = janus_embed_r32le(buf + 4);
    uint32_t arch = janus_embed_r32le(buf + 8);
    if (ver != 2u || arch == 0u) return JANUS_EMBED_ERR_CAPSULE;
    uint32_t reg_cnt = janus_embed_r32le(buf + 44);
    uint32_t meta_len = janus_embed_r32le(buf + 48);
    uint32_t ram_pay_len = janus_embed_r32le(buf + 52);
    size_t body = len - 128u;
    if ((uint64_t)reg_cnt * 8ULL + (uint64_t)meta_len + (uint64_t)ram_pay_len != (uint64_t)body) {
        return JANUS_EMBED_ERR_CAPSULE;
    }
    if (out_arch_id) *out_arch_id = arch;
    return JANUS_EMBED_OK;
}

#ifdef __cplusplus
}
#endif
#endif /* JANUS_EMBED_H */
