// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// shim/tls_lock.c - Cross-platform mutex primitives for TLS global state tables.
// Lock IDs: 0 = cipher slot table, 1 = entropy pool, 2 = session ticket cache, 3 = endpoint slots.

#include <stdint.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif !defined(__wasm__)
#include <pthread.h>
#endif

#define WING_TLS_LOCK_COUNT 5

#if defined(_WIN32)
static SRWLOCK g_wing_tls_locks[WING_TLS_LOCK_COUNT] = {
    SRWLOCK_INIT, SRWLOCK_INIT, SRWLOCK_INIT, SRWLOCK_INIT, SRWLOCK_INIT,
};

void wing_tls_state_lock(int32_t lock_id) {
    if (lock_id < 0 || lock_id >= WING_TLS_LOCK_COUNT) return;
    AcquireSRWLockExclusive(&g_wing_tls_locks[lock_id]);
}

void wing_tls_state_unlock(int32_t lock_id) {
    if (lock_id < 0 || lock_id >= WING_TLS_LOCK_COUNT) return;
    ReleaseSRWLockExclusive(&g_wing_tls_locks[lock_id]);
}
#elif !defined(__wasm__)
static pthread_mutex_t g_wing_tls_locks[WING_TLS_LOCK_COUNT] = {
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
};

void wing_tls_state_lock(int32_t lock_id) {
    if (lock_id < 0 || lock_id >= WING_TLS_LOCK_COUNT) return;
    pthread_mutex_lock(&g_wing_tls_locks[lock_id]);
}

void wing_tls_state_unlock(int32_t lock_id) {
    if (lock_id < 0 || lock_id >= WING_TLS_LOCK_COUNT) return;
    pthread_mutex_unlock(&g_wing_tls_locks[lock_id]);
}
#else
void wing_tls_state_lock(int32_t lock_id) { (void)lock_id; }

void wing_tls_state_unlock(int32_t lock_id) { (void)lock_id; }
#endif
