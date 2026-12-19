/* JANUS-AOT Multi-Threading, Per-Thread TLS, and 256-Bucket Striped Futex Runtime (T044)
 * Apache-2.0 clean-room runtime header; zero em/en dashes.
 */
#ifndef JANUS_RUNTIME_THREADS_H
#define JANUS_RUNTIME_THREADS_H

#include <stdint.h>
#include <stddef.h>

#if defined(__GNUC__) || defined(__clang__)
#define JANUS_THR_UNUSED __attribute__((unused))
#else
#define JANUS_THR_UNUSED
#endif

#define JANUS_ENOSYS           38
#define JANUS_EAGAIN           11
#define JANUS_ETIMEDOUT       110

#define JANUS_FUTEX_WAIT        0
#define JANUS_FUTEX_WAKE        1
#define JANUS_FUTEX_REQUEUE     3
#define JANUS_FUTEX_PRIVATE   128

#define JANUS_FUTEX_BUCKETS   256u

typedef struct {
    uint64_t fs_base;
    uint64_t gs_base;
    uint64_t tpidr_el0;
    uint64_t tp;
    uint32_t guest_tid;
} janus_guest_tls_t;

typedef struct janus_thread_cpu {
    uint64_t          regs[32];
    uint64_t          pc;
    uint64_t          sp;
    uint8_t          *shared_mem;
    uint64_t          shared_mem_len;
    janus_guest_tls_t tls;
    void             *user_fn_ctx;
    uint64_t        (*entry_fn)(struct janus_thread_cpu *self, uint64_t arg);
    uint64_t          entry_arg;
    uint64_t          exit_retval;
} janus_thread_cpu_t;

#if defined(__wasm__) && !defined(JANUS_WASM_THREADS)
static JANUS_THR_UNUSED janus_guest_tls_t *g_janus_current_tls = NULL;

static inline void janus_bind_thread_tls(janus_guest_tls_t *tls) { g_janus_current_tls = tls; }
static inline janus_guest_tls_t *janus_current_thread_tls(void) { return g_janus_current_tls; }

typedef struct { uint32_t dummy; } janus_host_thread_t;

static inline int janus_pthread_create(
    janus_host_thread_t *out_thr,
    janus_thread_cpu_t *child_cpu,
    uint64_t (*fn)(janus_thread_cpu_t *, uint64_t),
    uint64_t arg
) {
    (void)out_thr; (void)child_cpu; (void)fn; (void)arg;
    return -JANUS_ENOSYS;
}

static inline int janus_pthread_join(janus_host_thread_t *thr, uint64_t *out_ret) {
    (void)thr; (void)out_ret;
    return -JANUS_ENOSYS;
}

#elif defined(__wasm__) && defined(JANUS_WASM_THREADS)
static JANUS_THR_UNUSED _Thread_local janus_guest_tls_t *g_janus_current_tls = NULL;

static inline void janus_bind_thread_tls(janus_guest_tls_t *tls) { g_janus_current_tls = tls; }
static inline janus_guest_tls_t *janus_current_thread_tls(void) { return g_janus_current_tls; }

static inline uint32_t janus_wasm_atomic_fetch_add32(volatile uint32_t *addr, uint32_t delta) {
    return __atomic_fetch_add((uint32_t *)addr, delta, __ATOMIC_SEQ_CST);
}

static inline uint32_t janus_wasm_atomic_load32(const volatile uint32_t *addr) {
    return __atomic_load_n((const uint32_t *)addr, __ATOMIC_SEQ_CST);
}

static inline void janus_wasm_atomic_store32(volatile uint32_t *addr, uint32_t val) {
    __atomic_store_n((uint32_t *)addr, val, __ATOMIC_SEQ_CST);
}

static inline int janus_wasm_futex_wait32(volatile int32_t *addr, int32_t expected, int64_t timeout_ns) {
    return __builtin_wasm_memory_atomic_wait32((int32_t *)addr, expected, timeout_ns);
}

static inline int janus_wasm_futex_wake32(volatile int32_t *addr, uint32_t count) {
    return (int)__builtin_wasm_memory_atomic_notify((int32_t *)addr, count);
}

typedef struct { uint32_t worker_id; janus_thread_cpu_t *cpu; } janus_host_thread_t;

#elif defined(__unix__) || defined(__APPLE__)
#include <pthread.h>
#include <errno.h>
#include <time.h>

static JANUS_THR_UNUSED _Thread_local janus_guest_tls_t *g_janus_current_tls = NULL;

static inline void janus_bind_thread_tls(janus_guest_tls_t *tls) { g_janus_current_tls = tls; }
static inline janus_guest_tls_t *janus_current_thread_tls(void) { return g_janus_current_tls; }

typedef struct {
    pthread_t           handle;
    janus_thread_cpu_t *cpu;
} janus_host_thread_t;

static JANUS_THR_UNUSED void *janus_posix_thread_trampoline(void *raw) {
    janus_thread_cpu_t *cpu = (janus_thread_cpu_t *)raw;
    janus_bind_thread_tls(&cpu->tls);
    cpu->exit_retval = cpu->entry_fn(cpu, cpu->entry_arg);
    return NULL;
}

static inline int janus_pthread_create(
    janus_host_thread_t *out_thr,
    janus_thread_cpu_t *child_cpu,
    uint64_t (*fn)(janus_thread_cpu_t *, uint64_t),
    uint64_t arg
) {
    child_cpu->entry_fn = fn;
    child_cpu->entry_arg = arg;
    out_thr->cpu = child_cpu;
    int rc = pthread_create(&out_thr->handle, NULL, janus_posix_thread_trampoline, child_cpu);
    return (rc == 0) ? 0 : -rc;
}

static inline int janus_pthread_join(janus_host_thread_t *thr, uint64_t *out_ret) {
    int rc = pthread_join(thr->handle, NULL);
    if (rc != 0) return -rc;
    if (out_ret && thr->cpu) *out_ret = thr->cpu->exit_retval;
    return 0;
}

typedef struct janus_futex_waiter {
    uint64_t                   guest_va;
    pthread_cond_t             cv;
    int                        woken;
    struct janus_futex_waiter *next;
} janus_futex_waiter_t;

typedef struct {
    pthread_mutex_t       mtx;
    janus_futex_waiter_t *head;
    janus_futex_waiter_t *tail;
} janus_futex_bucket_t;

static JANUS_THR_UNUSED janus_futex_bucket_t g_janus_futex_table[JANUS_FUTEX_BUCKETS];
static JANUS_THR_UNUSED pthread_once_t g_janus_futex_once = PTHREAD_ONCE_INIT;

static JANUS_THR_UNUSED void janus_futex_init_buckets(void) {
    for (unsigned i = 0u; i < JANUS_FUTEX_BUCKETS; ++i) {
        pthread_mutex_init(&g_janus_futex_table[i].mtx, NULL);
        g_janus_futex_table[i].head = NULL;
        g_janus_futex_table[i].tail = NULL;
    }
}

static inline uint32_t janus_futex_hash(uint64_t guest_va) {
    uint64_t h = (guest_va >> 2) * 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h ^ (h >> 32)) & (JANUS_FUTEX_BUCKETS - 1u));
}

static inline void janus_futex_enqueue(janus_futex_bucket_t *b, janus_futex_waiter_t *w) {
    w->next = NULL;
    if (!b->tail) {
        b->head = w;
        b->tail = w;
    } else {
        b->tail->next = w;
        b->tail = w;
    }
}

static inline void janus_futex_unlink(janus_futex_bucket_t *b, janus_futex_waiter_t *target) {
    janus_futex_waiter_t *prev = NULL;
    janus_futex_waiter_t *cur = b->head;
    while (cur) {
        if (cur == target) {
            if (prev) prev->next = cur->next;
            else b->head = cur->next;
            if (b->tail == cur) b->tail = prev;
            cur->next = NULL;
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

static inline int janus_futex_sys(
    uint8_t *shared_mem,
    uint64_t mem_len,
    uint64_t uaddr,
    int futex_op,
    uint32_t val,
    uint64_t timeout_ns,
    uint64_t uaddr2,
    uint32_t val2_requeue_max
) {
    pthread_once(&g_janus_futex_once, janus_futex_init_buckets);
    if (uaddr < 4096ULL || uaddr + 4ULL > mem_len || (uaddr & 3ULL) != 0ULL) return -11;
    int cmd = futex_op & ~JANUS_FUTEX_PRIVATE;
    uint32_t b_idx = janus_futex_hash(uaddr);
    janus_futex_bucket_t *b = &g_janus_futex_table[b_idx];
    uint32_t *word_ptr = (uint32_t *)(void *)&shared_mem[uaddr];

    if (cmd == JANUS_FUTEX_WAIT) {
        pthread_mutex_lock(&b->mtx);
        uint32_t cur = __atomic_load_n(word_ptr, __ATOMIC_SEQ_CST);
        if (cur != val) {
            pthread_mutex_unlock(&b->mtx);
            return -JANUS_EAGAIN;
        }
        janus_futex_waiter_t waiter;
        waiter.guest_va = uaddr;
        waiter.woken = 0;
        waiter.next = NULL;
        pthread_cond_init(&waiter.cv, NULL);
        janus_futex_enqueue(b, &waiter);

        int rc = 0;
        if (timeout_ns > 0ULL) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            uint64_t total_ns = (uint64_t)ts.tv_nsec + timeout_ns;
            ts.tv_sec += (time_t)(total_ns / 1000000000ULL);
            ts.tv_nsec = (long)(total_ns % 1000000000ULL);
            while (!waiter.woken && rc == 0) rc = pthread_cond_timedwait(&waiter.cv, &b->mtx, &ts);
        } else {
            while (!waiter.woken) pthread_cond_wait(&waiter.cv, &b->mtx);
        }
        if (!waiter.woken) janus_futex_unlink(b, &waiter);
        pthread_mutex_unlock(&b->mtx);
        pthread_cond_destroy(&waiter.cv);
        return (rc == ETIMEDOUT && !waiter.woken) ? -JANUS_ETIMEDOUT : 0;
    }

    if (cmd == JANUS_FUTEX_WAKE) {
        pthread_mutex_lock(&b->mtx);
        uint32_t woken_cnt = 0u;
        janus_futex_waiter_t *cur = b->head;
        while (cur && woken_cnt < val) {
            janus_futex_waiter_t *nxt = cur->next;
            if (cur->guest_va == uaddr) {
                cur->woken = 1;
                janus_futex_unlink(b, cur);
                pthread_cond_signal(&cur->cv);
                woken_cnt++;
            }
            cur = nxt;
        }
        pthread_mutex_unlock(&b->mtx);
        return (int)woken_cnt;
    }

    if (cmd == JANUS_FUTEX_REQUEUE) {
        uint32_t b2_idx = janus_futex_hash(uaddr2);
        janus_futex_bucket_t *b2 = &g_janus_futex_table[b2_idx];
        if (b_idx == b2_idx) pthread_mutex_lock(&b->mtx);
        else if (b_idx < b2_idx) { pthread_mutex_lock(&b->mtx); pthread_mutex_lock(&b2->mtx); }
        else { pthread_mutex_lock(&b2->mtx); pthread_mutex_lock(&b->mtx); }

        uint32_t woken_cnt = 0u;
        uint32_t moved_cnt = 0u;
        janus_futex_waiter_t *cur = b->head;
        while (cur) {
            janus_futex_waiter_t *nxt = cur->next;
            if (cur->guest_va == uaddr) {
                if (woken_cnt < val) {
                    cur->woken = 1;
                    janus_futex_unlink(b, cur);
                    pthread_cond_signal(&cur->cv);
                    woken_cnt++;
                } else if (moved_cnt < val2_requeue_max) {
                    janus_futex_unlink(b, cur);
                    cur->guest_va = uaddr2;
                    janus_futex_enqueue(b2, cur);
                    moved_cnt++;
                }
            }
            cur = nxt;
        }
        if (b_idx != b2_idx) pthread_mutex_unlock(&b2->mtx);
        pthread_mutex_unlock(&b->mtx);
        return (int)(woken_cnt + moved_cnt);
    }
    return -JANUS_ENOSYS;
}

static inline int janus_WaitOnAddress(
    uint8_t *shared_mem, uint64_t mem_len, uint64_t addr, uint32_t compare_val, uint64_t timeout_ns
) {
    return janus_futex_sys(shared_mem, mem_len, addr, JANUS_FUTEX_WAIT, compare_val, timeout_ns, 0ULL, 0u);
}

static inline int janus_WakeByAddressSingle(uint8_t *shared_mem, uint64_t mem_len, uint64_t addr) {
    return janus_futex_sys(shared_mem, mem_len, addr, JANUS_FUTEX_WAKE, 1u, 0ULL, 0ULL, 0u);
}

static inline int janus_WakeByAddressAll(uint8_t *shared_mem, uint64_t mem_len, uint64_t addr) {
    return janus_futex_sys(shared_mem, mem_len, addr, JANUS_FUTEX_WAKE, 0x7FFFFFFFu, 0ULL, 0ULL, 0u);
}
#endif

#endif /* JANUS_RUNTIME_THREADS_H */
