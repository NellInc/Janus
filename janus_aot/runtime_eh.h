/* JANUS-AOT Portable Table-Driven C++ Exception & Win64 SEH/VEH Runtime (T042)
 * Apache-2.0 clean-room runtime header; zero em/en dashes; zero WASM host imports.
 */
#ifndef JANUS_RUNTIME_EH_H
#define JANUS_RUNTIME_EH_H

#include <stdint.h>
#include <stddef.h>

#if !defined(__wasm__) && !defined(JANUS_FREESTANDING_NO_LIBC)
#include <setjmp.h>
#define JANUS_EH_HAS_LONGJMP 1
#else
#define JANUS_EH_HAS_LONGJMP 0
#endif

#define JANUS_RC_OK             0
#define JANUS_RC_UNWIND        (-77)
#define JANUS_EH_UNHANDLED     (-78)
#define JANUS_TRAP_BOUNDS      (-11)
#define JANUS_TRAP_CFI         (-13)

#define JANUS_MAX_EH_DEPTH     128u
#define JANUS_MAX_VEH_HANDLERS  16u

#define JANUS_EXCEPTION_CONTINUE_EXECUTION (-1)
#define JANUS_EXCEPTION_CONTINUE_SEARCH      0

#define JANUS_CFI_CFA_SP_OFFSET      1u
#define JANUS_CFI_CFA_REG_OFFSET     2u
#define JANUS_CFI_RESTORE_REG_CFA    3u
#define JANUS_CFI_WIN64_ADD_SP       4u
#define JANUS_CFI_WIN64_POP_REG      5u
#define JANUS_CFI_WIN64_RESTORE_REG  6u

typedef struct {
    uint64_t guest_sp;
    uint64_t call_site_va;
    uint32_t fde_idx;
    uint32_t flags;
} janus_shadow_eh_frame_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(janus_shadow_eh_frame_t) == 24, "Shadow EH frame must be 24 bytes");
#endif

typedef struct {
    uint64_t pc_begin;
    uint64_t pc_end;
    uint32_t callsite_start;
    uint32_t callsite_count;
    uint32_t cfi_start;
    uint32_t cfi_count;
    uint32_t personality_kind;
} janus_eh_fde_t;

typedef struct {
    uint64_t cs_start;
    uint32_t cs_len;
    uint64_t landing_pad;
    int32_t  action_head;
} janus_eh_callsite_t;

typedef struct {
    int32_t type_filter;
    int32_t next_action;
} janus_eh_action_t;

typedef struct {
    uint32_t op;
    uint32_t reg;
    int32_t  offset;
} janus_eh_cfi_op_t;

typedef struct {
    int32_t  base_type_id;
    int32_t  offset_bytes;
    uint32_t is_public;
} janus_eh_rtti_base_t;

typedef struct {
    int32_t  type_id;
    uint64_t type_va;
    uint32_t kind;
    uint32_t base_start;
    uint32_t base_count;
} janus_eh_rtti_type_t;

typedef struct {
    const janus_eh_fde_t       *fdes;
    uint32_t                    fde_count;
    const janus_eh_callsite_t  *callsites;
    uint32_t                    callsite_count;
    const janus_eh_action_t    *actions;
    uint32_t                    action_count;
    const janus_eh_cfi_op_t    *cfi_ops;
    uint32_t                    cfi_op_count;
    const janus_eh_rtti_type_t *rtti_types;
    uint32_t                    rtti_type_count;
    const janus_eh_rtti_base_t *rtti_bases;
} janus_eh_catalog_t;

struct janus_eh_cpu_state;
typedef int (*janus_cleanup_hook_t)(struct janus_eh_cpu_state *s, uint64_t landing_pad_va);
typedef int (*janus_veh_callback_t)(struct janus_eh_cpu_state *s, uint32_t exc_code, uint64_t fault_va);

typedef struct {
    uint32_t             in_use;
    uint64_t             guest_handler_va;
    janus_veh_callback_t host_cb;
} janus_veh_entry_t;

typedef struct janus_eh_cpu_state {
    uint64_t                 regs[32];
    uint64_t                 pc;
    uint8_t                 *mem;
    uint64_t                 mem_len;
    int32_t                  arch_is_arm64;
    int32_t                  trap_code;

    janus_shadow_eh_frame_t  eh_stack[JANUS_MAX_EH_DEPTH];
    uint32_t                 eh_depth;

    uint32_t                 eh_active;
    uint64_t                 eh_exc_obj_va;
    uint64_t                 eh_adjusted_obj_va;
    int32_t                  eh_thrown_type_id;
    int32_t                  eh_matched_filter;
    uint64_t                 eh_target_landing_pad;
    uint32_t                 eh_target_depth;

    janus_cleanup_hook_t     cleanup_hook;

    janus_veh_entry_t        veh_list[JANUS_MAX_VEH_HANDLERS];
    uint32_t                 veh_count;

#if JANUS_EH_HAS_LONGJMP
    jmp_buf                  host_jmp_bufs[JANUS_MAX_EH_DEPTH];
    int32_t                  use_host_longjmp;
#endif
} janus_eh_cpu_state_t;

static inline int janus_eh_push_frame(
    janus_eh_cpu_state_t *s,
    uint32_t fde_idx,
    uint64_t guest_sp,
    uint64_t call_site_va
) {
    if (s->eh_depth >= JANUS_MAX_EH_DEPTH) return JANUS_EH_UNHANDLED;
    uint32_t idx = s->eh_depth++;
    s->eh_stack[idx].guest_sp = guest_sp;
    s->eh_stack[idx].call_site_va = call_site_va;
    s->eh_stack[idx].fde_idx = fde_idx;
    s->eh_stack[idx].flags = 0u;
    return (int)idx;
}

static inline void janus_eh_update_callsite(janus_eh_cpu_state_t *s, uint64_t call_site_va) {
    if (s->eh_depth > 0u) s->eh_stack[s->eh_depth - 1u].call_site_va = call_site_va;
}

static inline void janus_eh_pop_frame(janus_eh_cpu_state_t *s) {
    if (s->eh_depth > 0u) s->eh_depth--;
}

static inline const janus_eh_rtti_type_t *janus_eh_find_rtti(
    const janus_eh_catalog_t *cat,
    int32_t type_id
) {
    for (uint32_t i = 0u; i < cat->rtti_type_count; ++i) {
        if (cat->rtti_types[i].type_id == type_id) return &cat->rtti_types[i];
    }
    return NULL;
}

static inline int janus_eh_rtti_can_catch(
    const janus_eh_catalog_t *cat,
    int32_t thrown_type_id,
    int32_t catch_type_id,
    int64_t *out_adj_offset,
    uint32_t depth
) {
    if (catch_type_id == -1) {
        *out_adj_offset = 0;
        return 1;
    }
    if (thrown_type_id <= 0 || catch_type_id <= 0 || depth > 16u) return 0;
    if (thrown_type_id == catch_type_id) {
        *out_adj_offset = 0;
        return 1;
    }
    const janus_eh_rtti_type_t *rt = janus_eh_find_rtti(cat, thrown_type_id);
    if (!rt) return 0;
    int found = 0;
    int64_t best_off = 0;
    if (!cat->rtti_bases) return 0;
    for (uint32_t i = 0u; i < rt->base_count; ++i) {
        const janus_eh_rtti_base_t *edge = &cat->rtti_bases[rt->base_start + i];
        if (!edge->is_public) continue;
        int64_t sub_off = 0;
        if (janus_eh_rtti_can_catch(cat, edge->base_type_id, catch_type_id, &sub_off, depth + 1u)) {
            int64_t cand = (int64_t)edge->offset_bytes + sub_off;
            if (found && cand != best_off) return 0;
            found = 1;
            best_off = cand;
        }
    }
    if (found) {
        *out_adj_offset = best_off;
        return 1;
    }
    return 0;
}

static inline int janus_eh_replay_frame_cfi(
    janus_eh_cpu_state_t *s,
    const janus_eh_catalog_t *cat,
    const janus_shadow_eh_frame_t *frame
) {
    if (!s->mem || frame->fde_idx >= cat->fde_count) return JANUS_EH_UNHANDLED;
    const janus_eh_fde_t *fde = &cat->fdes[frame->fde_idx];
    if (fde->cfi_start > cat->cfi_op_count || fde->cfi_count > cat->cfi_op_count - fde->cfi_start) {
        s->trap_code = JANUS_TRAP_BOUNDS;
        return JANUS_TRAP_BOUNDS;
    }
    uint64_t sp = frame->guest_sp;
    uint64_t cfa = sp;
    s->regs[7] = sp;

    for (uint32_t i = 0u; i < fde->cfi_count; ++i) {
        const janus_eh_cfi_op_t *op = &cat->cfi_ops[fde->cfi_start + i];
        if (op->op == JANUS_CFI_CFA_SP_OFFSET) {
            cfa = (uint64_t)((int64_t)sp + (int64_t)op->offset);
        } else if (op->op == JANUS_CFI_CFA_REG_OFFSET) {
            uint64_t base = (op->reg == 7u) ? sp : ((op->reg < 32u) ? s->regs[op->reg] : sp);
            cfa = (uint64_t)((int64_t)base + (int64_t)op->offset);
        } else if (op->op == JANUS_CFI_RESTORE_REG_CFA) {
            uint64_t addr = (uint64_t)((int64_t)cfa + (int64_t)op->offset);
            if (addr < 4096ULL || addr > s->mem_len || s->mem_len - addr < 8ULL) {
                s->trap_code = JANUS_TRAP_BOUNDS;
                return JANUS_TRAP_BOUNDS;
            }
            if (op->reg < 32u) {
                uint64_t val = 0ULL;
                __builtin_memcpy(&val, &s->mem[addr], 8);
                s->regs[op->reg] = val;
            }
        } else if (op->op == JANUS_CFI_WIN64_ADD_SP) {
            sp = (uint64_t)((int64_t)sp + (int64_t)op->offset);
            s->regs[7] = sp;
            cfa = sp;
        } else if (op->op == JANUS_CFI_WIN64_POP_REG) {
            if (sp < 4096ULL || sp > s->mem_len || s->mem_len - sp < 8ULL) {
                s->trap_code = JANUS_TRAP_BOUNDS;
                return JANUS_TRAP_BOUNDS;
            }
            if (op->reg < 32u) {
                uint64_t val = 0ULL;
                __builtin_memcpy(&val, &s->mem[sp], 8);
                s->regs[op->reg] = val;
            }
            sp += 8ULL;
            s->regs[7] = sp;
            cfa = sp;
        } else if (op->op == JANUS_CFI_WIN64_RESTORE_REG) {
            uint64_t addr = (uint64_t)((int64_t)sp + (int64_t)op->offset);
            if (addr < 4096ULL || addr > s->mem_len || s->mem_len - addr < 8ULL) {
                s->trap_code = JANUS_TRAP_BOUNDS;
                return JANUS_TRAP_BOUNDS;
            }
            if (op->reg < 32u) {
                uint64_t val = 0ULL;
                __builtin_memcpy(&val, &s->mem[addr], 8);
                s->regs[op->reg] = val;
            }
        }
    }
    s->regs[7] = cfa;
    return JANUS_RC_OK;
}

static inline const janus_eh_callsite_t *janus_eh_bsearch_callsite(
    const janus_eh_catalog_t *cat,
    const janus_eh_fde_t *fde,
    uint64_t call_site_va
) {
    if (!cat->callsites || fde->callsite_start > cat->callsite_count ||
        fde->callsite_count > cat->callsite_count - fde->callsite_start) {
        return NULL;
    }
    int32_t lo = 0;
    int32_t hi = (int32_t)fde->callsite_count - 1;
    while (lo <= hi) {
        int32_t mid = lo + ((hi - lo) >> 1);
        const janus_eh_callsite_t *cs = &cat->callsites[fde->callsite_start + (uint32_t)mid];
        if (call_site_va < cs->cs_start) hi = mid - 1;
        else if (call_site_va >= cs->cs_start + (uint64_t)cs->cs_len) lo = mid + 1;
        else return cs;
    }
    return NULL;
}

static inline uint64_t janus_AddVectoredExceptionHandler(
    janus_eh_cpu_state_t *s,
    uint32_t first,
    uint64_t guest_handler_va,
    janus_veh_callback_t host_cb
) {
    if (s->veh_count >= JANUS_MAX_VEH_HANDLERS) return 0ULL;
    uint32_t insert_at = (first != 0u) ? 0u : s->veh_count;
    if (first != 0u) {
        for (uint32_t i = s->veh_count; i > 0u; --i) s->veh_list[i] = s->veh_list[i - 1u];
    }
    s->veh_list[insert_at].in_use = 1u;
    s->veh_list[insert_at].guest_handler_va = guest_handler_va;
    s->veh_list[insert_at].host_cb = host_cb;
    s->veh_count++;
    return guest_handler_va ? guest_handler_va : (uint64_t)(insert_at + 1u);
}

static inline int janus_dispatch_veh(
    janus_eh_cpu_state_t *s,
    uint32_t exc_code,
    uint64_t fault_va
) {
    for (uint32_t i = 0u; i < s->veh_count; ++i) {
        if (s->veh_list[i].in_use && s->veh_list[i].host_cb) {
            if (s->veh_list[i].host_cb(s, exc_code, fault_va) == JANUS_EXCEPTION_CONTINUE_EXECUTION) {
                return JANUS_EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }
    return JANUS_EXCEPTION_CONTINUE_SEARCH;
}

static inline int janus_eh_raise_exception(
    janus_eh_cpu_state_t *s,
    const janus_eh_catalog_t *cat,
    uint64_t exc_obj_va,
    int32_t thrown_type_id,
    uint32_t win32_exc_code
) {
    if (s->veh_count > 0u) {
        if (janus_dispatch_veh(s, win32_exc_code, s->pc) == JANUS_EXCEPTION_CONTINUE_EXECUTION) {
            return JANUS_RC_OK;
        }
    }

    int32_t found_depth = -1;
    uint64_t target_lpad = 0ULL;
    int32_t matched_filter = 0;
    int64_t ptr_adj = 0;

    for (int32_t d = (int32_t)s->eh_depth - 1; d >= 0; --d) {
        const janus_shadow_eh_frame_t *fr = &s->eh_stack[d];
        if (fr->fde_idx >= cat->fde_count) continue;
        const janus_eh_fde_t *fde = &cat->fdes[fr->fde_idx];
        const janus_eh_callsite_t *cs = janus_eh_bsearch_callsite(cat, fde, fr->call_site_va);
        if (!cs || cs->landing_pad == 0ULL || cs->action_head < 0) continue;
        int32_t act_idx = cs->action_head;
        uint32_t act_steps = 0u;
        while (act_idx >= 0 && (uint32_t)act_idx < cat->action_count && act_steps++ < 64u) {
            const janus_eh_action_t *act = &cat->actions[act_idx];
            if (act->type_filter != 0) {
                int64_t cand_adj = 0;
                if (janus_eh_rtti_can_catch(cat, thrown_type_id, act->type_filter, &cand_adj, 0u)) {
                    found_depth = d;
                    target_lpad = cs->landing_pad;
                    matched_filter = (act->type_filter == -1) ? 1 : act->type_filter;
                    ptr_adj = cand_adj;
                    break;
                }
            }
            act_idx = act->next_action;
        }
        if (found_depth >= 0) break;
    }

    if (found_depth < 0) {
        s->eh_active = 0u;
        return JANUS_EH_UNHANDLED;
    }

    for (int32_t d = (int32_t)s->eh_depth - 1; d > found_depth; --d) {
        const janus_shadow_eh_frame_t *fr = &s->eh_stack[d];
        if (fr->fde_idx >= cat->fde_count) {
            s->trap_code = JANUS_TRAP_BOUNDS;
            return JANUS_TRAP_BOUNDS;
        }
        const janus_eh_fde_t *fde = &cat->fdes[fr->fde_idx];
        const janus_eh_callsite_t *cs = janus_eh_bsearch_callsite(cat, fde, fr->call_site_va);
        if (cs && cs->landing_pad != 0ULL && s->cleanup_hook) {
            int crc = s->cleanup_hook(s, cs->landing_pad);
            if (crc != 0) return crc;
        }
        int rrc = janus_eh_replay_frame_cfi(s, cat, fr);
        if (rrc != JANUS_RC_OK) return rrc;
        s->eh_depth = (uint32_t)d;
    }

    s->eh_active = 1u;
    s->eh_exc_obj_va = exc_obj_va;
    s->eh_adjusted_obj_va = (uint64_t)((int64_t)exc_obj_va + ptr_adj);
    s->eh_thrown_type_id = thrown_type_id;
    s->eh_matched_filter = matched_filter;
    s->eh_target_landing_pad = target_lpad;
    s->eh_target_depth = (uint32_t)found_depth;

    s->regs[0] = s->eh_adjusted_obj_va;
    s->regs[1] = (uint64_t)(uint32_t)matched_filter;
    s->pc = target_lpad;

#if JANUS_EH_HAS_LONGJMP
    if (s->use_host_longjmp && s->eh_stack[found_depth].flags == 1u) {
        longjmp(s->host_jmp_bufs[found_depth], 1);
    }
#endif
    return JANUS_RC_UNWIND;
}

static inline int janus_cxa_throw(
    janus_eh_cpu_state_t *s,
    const janus_eh_catalog_t *cat,
    uint64_t thrown_obj_va,
    int32_t type_id
) {
    return janus_eh_raise_exception(s, cat, thrown_obj_va, type_id, 0xE06D7363u);
}

static inline uint64_t janus_cxa_begin_catch(janus_eh_cpu_state_t *s) {
    return s->eh_adjusted_obj_va;
}

static inline void janus_cxa_end_catch(janus_eh_cpu_state_t *s) {
    s->eh_active = 0u;
}

#endif /* JANUS_RUNTIME_EH_H */
