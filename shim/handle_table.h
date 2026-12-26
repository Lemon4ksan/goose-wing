// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Thread-safe generational opaque handle registry shared by C11 shims.
// Prevents raw heap pointer disclosure and stale-copy UAF / double-free bugs.
#ifndef WING_HANDLE_TABLE_H
#define WING_HANDLE_TABLE_H

#include <stdint.h>
#include <stddef.h>

#if defined(__wasm__)
typedef struct {
    int dummy;
} wing_ht_lock_t;
#define WING_HT_LOCK_INIT {0}
static inline void wing_ht_lock(wing_ht_lock_t *l) { (void)l; }
static inline void wing_ht_unlock(wing_ht_lock_t *l) { (void)l; }
static inline void wing_ht_cpu_yield(void) {}
static inline uint64_t wing_ht_load_seq_u64(const volatile uint64_t *p) { return *p; }
static inline void wing_ht_store_seq_u64(volatile uint64_t *p, uint64_t v) { *p = v; }
static inline int64_t wing_ht_load_seq_i64(const volatile int64_t *p) { return *p; }
static inline int64_t wing_ht_add_seq_i64(volatile int64_t *p, int64_t d) {
    *p += d;
    return *p;
}
static inline int64_t wing_ht_add_rel_i64(volatile int64_t *p, int64_t d) {
    *p += d;
    return *p;
}
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef SRWLOCK wing_ht_lock_t;
#define WING_HT_LOCK_INIT SRWLOCK_INIT
static inline void wing_ht_lock(wing_ht_lock_t *l) { AcquireSRWLockExclusive(l); }
static inline void wing_ht_unlock(wing_ht_lock_t *l) { ReleaseSRWLockExclusive(l); }
static inline void wing_ht_cpu_yield(void) { SwitchToThread(); }
#if defined(_MSC_VER) && !defined(__clang__)
static inline uint64_t wing_ht_load_seq_u64(const volatile uint64_t *p) {
    MemoryBarrier();
    return (uint64_t)ReadAcquire64((const volatile LONG64 *)p);
}
static inline void wing_ht_store_seq_u64(volatile uint64_t *p, uint64_t v) {
    WriteRelease64((volatile LONG64 *)p, (LONG64)v);
    MemoryBarrier();
}
static inline int64_t wing_ht_load_seq_i64(const volatile int64_t *p) {
    MemoryBarrier();
    return (int64_t)ReadAcquire64((const volatile LONG64 *)p);
}
static inline int64_t wing_ht_add_seq_i64(volatile int64_t *p, int64_t d) {
    return (int64_t)InterlockedExchangeAdd64((volatile LONG64 *)p, (LONG64)d) + d;
}
static inline int64_t wing_ht_add_rel_i64(volatile int64_t *p, int64_t d) {
    return (int64_t)InterlockedExchangeAdd64((volatile LONG64 *)p, (LONG64)d) + d;
}
#else
static inline uint64_t wing_ht_load_seq_u64(const volatile uint64_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline void wing_ht_store_seq_u64(volatile uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_SEQ_CST); }
static inline int64_t wing_ht_load_seq_i64(const volatile int64_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline int64_t wing_ht_add_seq_i64(volatile int64_t *p, int64_t d) {
    return __atomic_add_fetch(p, d, __ATOMIC_SEQ_CST);
}
static inline int64_t wing_ht_add_rel_i64(volatile int64_t *p, int64_t d) {
    return __atomic_add_fetch(p, d, __ATOMIC_RELEASE);
}
#endif
#else
#include <pthread.h>
#include <sched.h>
typedef pthread_mutex_t wing_ht_lock_t;
#define WING_HT_LOCK_INIT PTHREAD_MUTEX_INITIALIZER
static inline void wing_ht_lock(wing_ht_lock_t *l) { pthread_mutex_lock(l); }
static inline void wing_ht_unlock(wing_ht_lock_t *l) { pthread_mutex_unlock(l); }
static inline void wing_ht_cpu_yield(void) { sched_yield(); }
static inline uint64_t wing_ht_load_seq_u64(const volatile uint64_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline void wing_ht_store_seq_u64(volatile uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_SEQ_CST); }
static inline int64_t wing_ht_load_seq_i64(const volatile int64_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static inline int64_t wing_ht_add_seq_i64(volatile int64_t *p, int64_t d) {
    return __atomic_add_fetch(p, d, __ATOMIC_SEQ_CST);
}
static inline int64_t wing_ht_add_rel_i64(volatile int64_t *p, int64_t d) {
    return __atomic_add_fetch(p, d, __ATOMIC_RELEASE);
}
#endif

#define WING_HT_LIVE_BIT (1ULL << 63)
#define WING_HT_CLOSING_BIT (1ULL << 62)

typedef struct {
    volatile uint64_t state_gen;
    volatile int64_t active_ops;
    void *ptr;
} wing_hslot_t;

typedef struct {
    wing_ht_lock_t lock;
    uint32_t cap;
    uint32_t next_gen;
    uint32_t cursor;
    wing_hslot_t *slots;
} wing_htable_t;

static inline uint64_t wing_ht_insert(wing_htable_t *tbl, void *ptr) {
    if (!tbl || !tbl->slots || tbl->cap == 0 || !ptr) return 0;
    wing_ht_lock(&tbl->lock);
    uint32_t cap = tbl->cap;
    for (uint32_t step = 0; step < cap; step++) {
        uint32_t idx = (tbl->cursor + step) % cap;
        wing_hslot_t *slot = &tbl->slots[idx];
        if (wing_ht_load_seq_u64(&slot->state_gen) == 0 && wing_ht_load_seq_i64(&slot->active_ops) == 0 &&
            slot->ptr == NULL) {
            uint32_t gen = tbl->next_gen & 0x3FFFFFFFu;
            tbl->next_gen = (tbl->next_gen + 1u) & 0x3FFFFFFFu;
            if (gen == 0) {
                gen = 1u;
                tbl->next_gen = 2u;
            }
            tbl->cursor = (idx + 1u) % cap;
            slot->ptr = ptr;
            wing_ht_store_seq_u64(&slot->state_gen, WING_HT_LIVE_BIT | (uint64_t)gen);
            wing_ht_unlock(&tbl->lock);
            return ((uint64_t)gen << 32) | (uint64_t)(idx + 1u);
        }
    }
    wing_ht_unlock(&tbl->lock);
    return 0;
}

static inline void *wing_ht_acquire(wing_htable_t *tbl, uint64_t handle, wing_hslot_t **out_slot) {
    if (!tbl || !tbl->slots || handle == 0) return NULL;
    uint32_t raw_idx = (uint32_t)handle;
    uint32_t gen = (uint32_t)(handle >> 32);
    if (raw_idx == 0 || raw_idx > tbl->cap || gen == 0) return NULL;
    wing_hslot_t *slot = &tbl->slots[raw_idx - 1u];
    uint64_t expected = WING_HT_LIVE_BIT | (uint64_t)gen;
    if (wing_ht_load_seq_u64(&slot->state_gen) != expected) return NULL;
    wing_ht_add_seq_i64(&slot->active_ops, 1);
    if (wing_ht_load_seq_u64(&slot->state_gen) != expected) {
        wing_ht_add_rel_i64(&slot->active_ops, -1);
        return NULL;
    }
    if (out_slot) *out_slot = slot;
    return slot->ptr;
}

static inline void wing_ht_release(wing_hslot_t *slot) {
    if (slot) wing_ht_add_rel_i64(&slot->active_ops, -1);
}

static inline void *wing_ht_take_for_close(wing_htable_t *tbl, uint64_t handle, wing_hslot_t **out_slot) {
    if (!tbl || !tbl->slots || handle == 0) return NULL;
    uint32_t raw_idx = (uint32_t)handle;
    uint32_t gen = (uint32_t)(handle >> 32);
    if (raw_idx == 0 || raw_idx > tbl->cap || gen == 0) return NULL;
    wing_hslot_t *slot = &tbl->slots[raw_idx - 1u];
    uint64_t expected = WING_HT_LIVE_BIT | (uint64_t)gen;
    wing_ht_lock(&tbl->lock);
    if (wing_ht_load_seq_u64(&slot->state_gen) != expected) {
        wing_ht_unlock(&tbl->lock);
        return NULL;
    }
    wing_ht_store_seq_u64(&slot->state_gen, WING_HT_CLOSING_BIT);
    void *ptr = slot->ptr;
    wing_ht_unlock(&tbl->lock);
    while (wing_ht_load_seq_i64(&slot->active_ops) != 0) {
        wing_ht_cpu_yield();
    }
    // Clear ptr only after all in-flight readers decrement active_ops to avoid racing with acquire.
    slot->ptr = NULL;
    if (out_slot) *out_slot = slot;
    return ptr;
}

static inline void wing_ht_finish_close(wing_hslot_t *slot) {
    if (slot) wing_ht_store_seq_u64(&slot->state_gen, 0ULL);
}

#endif
