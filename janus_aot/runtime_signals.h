/* JANUS-AOT Async Signal Checkpoints, sigaltstack, setjmp/longjmp & Win32 Fibers (T046)
 * Apache-2.0 clean-room runtime header; zero em/en dashes.
 */
#ifndef JANUS_RUNTIME_SIGNALS_H
#define JANUS_RUNTIME_SIGNALS_H

#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>

#define JANUS_MAX_SIGNALS       64u
#define JANUS_SA_ONSTACK        0x08000000u
#define JANUS_SA_RESETHAND      0x80000000u
#define JANUS_SA_NODEFER        0x40000000u
#define JANUS_SA_SIGINFO        0x00000004u

#define JANUS_SS_ONSTACK        1u
#define JANUS_SS_DISABLE        2u

#define JANUS_SIGFRAME_MAGIC    0x4A53494755435458ULL
#define JANUS_JMPBUF_MAGIC      0x4A5345544A4D5031ULL
#define JANUS_MAX_FIBERS        32u

typedef struct {
    uint64_t handler_va;
    uint64_t sa_mask;
    uint32_t sa_flags;
} janus_guest_sigaction_t;

typedef struct {
    uint64_t ss_sp;
    uint64_t ss_size;
    uint32_t ss_flags;
} janus_guest_stack_t;

typedef struct {
    uint64_t magic;
    uint32_t signo;
    uint32_t si_code;
    uint64_t fault_addr;
    uint64_t saved_pc;
    uint64_t saved_sp;
    uint64_t saved_mask;
    uint32_t was_on_altstack;
    uint32_t saved_eh_depth;
    uint64_t saved_regs[16];
} janus_guest_sigframe_t;

typedef struct {
    uint64_t magic;
    uint64_t callee_regs[16];
    uint64_t sp;
    uint64_t resume_pc;
    uint64_t sigmask;
    uint32_t eh_depth;
    uint32_t pad;
} janus_guest_jmpbuf_t;

typedef struct {
    uint32_t in_use;
    uint64_t entry_va;
    uint64_t param;
    uint64_t regs[16];
    uint64_t sp;
    uint64_t pc;
    uint32_t eh_depth;
} janus_win32_fiber_t;

typedef struct {
    janus_guest_sigaction_t actions[JANUS_MAX_SIGNALS];
    atomic_ullong           pending_signals;
} janus_sig_proc_table_t;

typedef struct {
    uint64_t                regs[16];
    uint64_t                pc;
    uint64_t                sp;
    uint64_t                blocked_mask;
    uint32_t                eh_depth;
    int32_t                 trap_code;
    uint8_t                *mem;
    uint64_t                mem_len;
    janus_guest_stack_t     altstack;
    int                   (*cfi_is_valid)(uint64_t target_va);
    janus_win32_fiber_t     fibers[JANUS_MAX_FIBERS];
    uint32_t                current_fiber;
} janus_sig_thread_ctx_t;

static inline int janus_guest_sigaction(
    janus_sig_proc_table_t *proc, uint32_t signo,
    const janus_guest_sigaction_t *act, janus_guest_sigaction_t *oldact
) {
    if (signo == 0u || signo >= JANUS_MAX_SIGNALS || signo == 9u || signo == 19u) return -22;
    if (oldact) *oldact = proc->actions[signo];
    if (act) proc->actions[signo] = *act;
    return 0;
}

static inline int janus_guest_sigaltstack(
    janus_sig_thread_ctx_t *thr, const janus_guest_stack_t *ss, janus_guest_stack_t *oss
) {
    if (oss) *oss = thr->altstack;
    if (ss) {
        if (thr->altstack.ss_flags & JANUS_SS_ONSTACK) return -1;
        if (!(ss->ss_flags & JANUS_SS_DISABLE) && ss->ss_size < sizeof(janus_guest_sigframe_t) * 2u) return -12;
        thr->altstack = *ss;
    }
    return 0;
}

static inline void janus_sig_raise(janus_sig_proc_table_t *proc, uint32_t signo) {
    if (signo > 0u && signo < JANUS_MAX_SIGNALS) {
        atomic_fetch_or_explicit(&proc->pending_signals, (1ULL << signo), memory_order_release);
    }
}

static inline int janus_sig_poll_checkpoint(janus_sig_proc_table_t *proc, janus_sig_thread_ctx_t *thr) {
    uint64_t pend = atomic_load_explicit(&proc->pending_signals, memory_order_acquire);
    uint64_t deliverable = pend & ~thr->blocked_mask;
    if (deliverable == 0ULL) return 0;
    uint32_t signo = 1u;
    while (signo < JANUS_MAX_SIGNALS && ((deliverable >> signo) & 1ULL) == 0ULL) signo++;
    if (signo >= JANUS_MAX_SIGNALS) return 0;
    uint64_t bit = 1ULL << signo;
    uint64_t prev = atomic_fetch_and_explicit(&proc->pending_signals, ~bit, memory_order_acq_rel);
    if ((prev & bit) == 0ULL) return 0;

    janus_guest_sigaction_t act = proc->actions[signo];
    if (act.handler_va == 0ULL) return 0;
    if (thr->cfi_is_valid && !thr->cfi_is_valid(act.handler_va)) { thr->trap_code = -13; return -13; }

    uint32_t was_on_alt = (thr->altstack.ss_flags & JANUS_SS_ONSTACK) ? 1u : 0u;
    uint64_t frame_top = thr->sp;
    if ((act.sa_flags & JANUS_SA_ONSTACK) && !(thr->altstack.ss_flags & JANUS_SS_DISABLE) && !was_on_alt) {
        frame_top = thr->altstack.ss_sp + thr->altstack.ss_size;
        thr->altstack.ss_flags |= JANUS_SS_ONSTACK;
    }

    if (!thr->mem || frame_top < sizeof(janus_guest_sigframe_t) + 4096ULL) {
        thr->trap_code = -11;
        return -11;
    }
    uint64_t frame_va = (frame_top - sizeof(janus_guest_sigframe_t)) & ~15ULL;
    if (frame_va < 4096ULL || frame_va > thr->mem_len || thr->mem_len - frame_va < sizeof(janus_guest_sigframe_t)) {
        thr->trap_code = -11;
        return -11;
    }

    janus_guest_sigframe_t frame;
    frame.magic = JANUS_SIGFRAME_MAGIC;
    frame.signo = signo;
    frame.si_code = 0u;
    frame.fault_addr = 0ULL;
    frame.saved_pc = thr->pc;
    frame.saved_sp = thr->sp;
    frame.saved_mask = thr->blocked_mask;
    frame.was_on_altstack = was_on_alt;
    frame.saved_eh_depth = thr->eh_depth;
    for (unsigned i = 0u; i < 16u; ++i) frame.saved_regs[i] = thr->regs[i];
    __builtin_memcpy(&thr->mem[frame_va], &frame, sizeof(frame));

    thr->blocked_mask |= act.sa_mask;
    if (!(act.sa_flags & JANUS_SA_NODEFER)) thr->blocked_mask |= bit;
    if (act.sa_flags & JANUS_SA_RESETHAND) proc->actions[signo].handler_va = 0ULL;

    thr->regs[0] = signo;
    thr->regs[1] = frame_va;
    thr->sp = frame_va;
    thr->pc = act.handler_va;
    return (int)signo;
}

static inline int janus_guest_sigreturn(janus_sig_thread_ctx_t *thr) {
    uint64_t frame_va = thr->sp;
    if (!thr->mem || frame_va < 4096ULL || frame_va > thr->mem_len || thr->mem_len - frame_va < sizeof(janus_guest_sigframe_t)) {
        thr->trap_code = -11;
        return -11;
    }
    janus_guest_sigframe_t frame;
    __builtin_memcpy(&frame, &thr->mem[frame_va], sizeof(frame));
    if (frame.magic != JANUS_SIGFRAME_MAGIC) { thr->trap_code = -13; return -13; }
    if (thr->cfi_is_valid && !thr->cfi_is_valid(frame.saved_pc)) { thr->trap_code = -13; return -13; }
    for (unsigned i = 0u; i < 16u; ++i) thr->regs[i] = frame.saved_regs[i];
    thr->pc = frame.saved_pc;
    thr->sp = frame.saved_sp;
    thr->blocked_mask = frame.saved_mask;
    thr->eh_depth = frame.saved_eh_depth;
    if (!frame.was_on_altstack) thr->altstack.ss_flags &= ~JANUS_SS_ONSTACK;
    return 0;
}

static inline int janus_guest_setjmp(janus_sig_thread_ctx_t *thr, uint64_t env_va, uint64_t resume_pc) {
    if (!thr->mem || env_va < 4096ULL || env_va > thr->mem_len || thr->mem_len - env_va < sizeof(janus_guest_jmpbuf_t)) {
        thr->trap_code = -11;
        return -11;
    }
    janus_guest_jmpbuf_t jb;
    jb.magic = JANUS_JMPBUF_MAGIC;
    for (unsigned i = 0u; i < 16u; ++i) jb.callee_regs[i] = thr->regs[i];
    jb.sp = thr->sp;
    jb.resume_pc = resume_pc;
    jb.sigmask = thr->blocked_mask;
    jb.eh_depth = thr->eh_depth;
    jb.pad = 0u;
    __builtin_memcpy(&thr->mem[env_va], &jb, sizeof(jb));
    thr->regs[0] = 0ULL;
    return 0;
}

static inline int janus_guest_longjmp(janus_sig_thread_ctx_t *thr, uint64_t env_va, int val) {
    if (!thr->mem || env_va < 4096ULL || env_va > thr->mem_len || thr->mem_len - env_va < sizeof(janus_guest_jmpbuf_t)) {
        thr->trap_code = -11;
        return -11;
    }
    janus_guest_jmpbuf_t jb;
    __builtin_memcpy(&jb, &thr->mem[env_va], sizeof(jb));
    if (jb.magic != JANUS_JMPBUF_MAGIC) { thr->trap_code = -13; return -13; }
    if (thr->cfi_is_valid && !thr->cfi_is_valid(jb.resume_pc)) { thr->trap_code = -13; return -13; }
    for (unsigned i = 0u; i < 16u; ++i) thr->regs[i] = jb.callee_regs[i];
    thr->sp = jb.sp;
    thr->pc = jb.resume_pc;
    thr->blocked_mask = jb.sigmask;
    thr->eh_depth = jb.eh_depth;
    thr->regs[0] = (uint64_t)(uint32_t)((val == 0) ? 1 : val);
    return 0;
}

static inline int janus_ConvertThreadToFiber(janus_sig_thread_ctx_t *thr, uint64_t param) {
    thr->fibers[0].in_use = 1u;
    thr->fibers[0].param = param;
    thr->current_fiber = 0u;
    return 0;
}

static inline int janus_CreateFiber(janus_sig_thread_ctx_t *thr, uint64_t stack_top_va, uint64_t start_va, uint64_t param) {
    if (thr->cfi_is_valid && !thr->cfi_is_valid(start_va)) { thr->trap_code = -13; return -13; }
    for (uint32_t i = 1u; i < JANUS_MAX_FIBERS; ++i) {
        if (!thr->fibers[i].in_use) {
            __builtin_memset(&thr->fibers[i], 0, sizeof(janus_win32_fiber_t));
            thr->fibers[i].in_use = 1u;
            thr->fibers[i].entry_va = start_va;
            thr->fibers[i].param = param;
            thr->fibers[i].sp = stack_top_va;
            thr->fibers[i].pc = start_va;
            thr->fibers[i].regs[0] = param;
            return (int)i;
        }
    }
    return -12;
}

static inline int janus_SwitchToFiber(janus_sig_thread_ctx_t *thr, uint32_t target_id) {
    if (target_id >= JANUS_MAX_FIBERS || !thr->fibers[target_id].in_use) return -22;
    uint32_t cur = thr->current_fiber;
    if (cur >= JANUS_MAX_FIBERS) return -22;
    janus_win32_fiber_t *f_cur = &thr->fibers[cur];
    for (unsigned i = 0u; i < 16u; ++i) f_cur->regs[i] = thr->regs[i];
    f_cur->sp = thr->sp; f_cur->pc = thr->pc; f_cur->eh_depth = thr->eh_depth;

    janus_win32_fiber_t *f_nxt = &thr->fibers[target_id];
    for (unsigned i = 0u; i < 16u; ++i) thr->regs[i] = f_nxt->regs[i];
    thr->sp = f_nxt->sp; thr->pc = f_nxt->pc; thr->eh_depth = f_nxt->eh_depth;
    thr->current_fiber = target_id;
    return 0;
}

#endif /* JANUS_RUNTIME_SIGNALS_H */
