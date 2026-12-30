// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Linux io_uring Kernel-Bypass C Shim.
// Executes direct Linux kernel syscalls (__NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register)
// and mmaps SQ/CQ rings, SQE arrays, and provided buffer rings matching axboe/liburing ABI contracts.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>

// Goose emits all structs and slice headers under #pragma pack(push, 1).
// Every FFI struct here MUST be 1-byte packed so multi-element slice indexing
// matches Goose byte-for-byte and unaligned slice pointers never trigger UBSan/SIMD faults.
#pragma pack(push, 1)
typedef struct {
    const uint8_t *data;
    int64_t len;
} wing_uring_bytes_ro;

typedef struct {
    uint8_t *data;
    int64_t len;
} wing_uring_bytes_rw;

typedef struct {
    uint64_t iov_base;
    uint64_t iov_len;
} WING_URING_IOVEC;

_Static_assert(sizeof(WING_URING_IOVEC) == 16, "WING_URING_IOVEC must match Goose UringIovec (16B)");

typedef struct {
    const WING_URING_IOVEC *data;
    int64_t len;
} wing_iovecs_ro;

typedef struct {
    uint8_t opcode;
    uint8_t flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off;
    uint64_t addr;
    uint32_t len;
    uint32_t op_flags;
    uint64_t user_data;
    uint16_t buf_index;
    int32_t splice_fd_in;
} WING_URING_SQE;

_Static_assert(sizeof(WING_URING_SQE) == 46, "WING_URING_SQE must match packed Goose UringSqe (46B)");

typedef struct {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
} WING_URING_CQE;

_Static_assert(sizeof(WING_URING_CQE) == 16, "WING_URING_CQE must match packed Goose UringCqe (16B)");

typedef struct {
    const WING_URING_SQE *data;
    int64_t len;
} wing_sqes_ro;

typedef struct {
    WING_URING_CQE *data;
    int64_t len;
} wing_cqes_rw;

typedef struct {
    const int32_t *data;
    int64_t len;
} wing_i32s_ro;

typedef struct {
    const uint16_t *data;
    int64_t len;
} wing_u16s_ro;
#pragma pack(pop)

uint64_t wing_uring_slice_addr(wing_uring_bytes_ro buf) { return (uint64_t)(uintptr_t)buf.data; }

#if defined(__linux__)
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <linux/io_uring.h>
#include <errno.h>

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif

#ifndef IORING_OFF_SQ_RING
#define IORING_OFF_SQ_RING 0ULL
#endif
#ifndef IORING_OFF_CQ_RING
#define IORING_OFF_CQ_RING 0x8000000ULL
#endif
#ifndef IORING_OFF_SQES
#define IORING_OFF_SQES 0x10000000ULL
#endif

#ifndef IORING_SETUP_SQPOLL
#define IORING_SETUP_SQPOLL (1U << 1)
#endif
#ifndef IORING_SETUP_SUBMIT_ALL
#define IORING_SETUP_SUBMIT_ALL (1U << 7)
#endif
#ifndef IORING_SETUP_COOP_TASKRUN
#define IORING_SETUP_COOP_TASKRUN (1U << 8)
#endif
#ifndef IORING_SETUP_SINGLE_ISSUER
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#endif
#ifndef IORING_SETUP_DEFER_TASKRUN
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)
#endif

#ifndef IORING_SQ_NEED_WAKEUP
#define IORING_SQ_NEED_WAKEUP (1U << 0)
#endif
#ifndef IORING_SQ_CQ_OVERFLOW
#define IORING_SQ_CQ_OVERFLOW (1U << 1)
#endif
#ifndef IORING_SQ_TASKRUN
#define IORING_SQ_TASKRUN (1U << 2)
#endif

#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP (1U << 0)
#endif
#ifndef IORING_FEAT_FAST_POLL
#define IORING_FEAT_FAST_POLL (1U << 5)
#endif
#ifndef IORING_FEAT_EXT_ARG
#define IORING_FEAT_EXT_ARG (1U << 8)
#endif

#ifndef IORING_ENTER_GETEVENTS
#define IORING_ENTER_GETEVENTS (1U << 0)
#endif
#ifndef IORING_ENTER_SQ_WAKEUP
#define IORING_ENTER_SQ_WAKEUP (1U << 1)
#endif
#ifndef IORING_ENTER_EXT_ARG
#define IORING_ENTER_EXT_ARG (1U << 3)
#endif

#ifndef IORING_OP_NOP
#define IORING_OP_NOP 0
#endif
#ifndef IORING_OP_TIMEOUT
#define IORING_OP_TIMEOUT 11
#endif
#ifndef IORING_OP_SPLICE
#define IORING_OP_SPLICE 34
#endif
#ifndef IORING_REGISTER_BUFFERS
#define IORING_REGISTER_BUFFERS 0
#endif
#ifndef IORING_UNREGISTER_BUFFERS
#define IORING_UNREGISTER_BUFFERS 1
#endif
#ifndef IORING_REGISTER_FILES
#define IORING_REGISTER_FILES 2
#endif
#ifndef IORING_UNREGISTER_FILES
#define IORING_UNREGISTER_FILES 3
#endif
#ifndef IORING_REGISTER_FILES_UPDATE
#define IORING_REGISTER_FILES_UPDATE 6
#endif
#ifndef IORING_REGISTER_FILES2
#define IORING_REGISTER_FILES2 13
#endif
#ifndef IORING_RSRC_REGISTER_SPARSE
#define IORING_RSRC_REGISTER_SPARSE (1U << 0)
#endif
#ifndef IORING_REGISTER_PBUF_RING
#define IORING_REGISTER_PBUF_RING 22
#endif
#ifndef IORING_UNREGISTER_PBUF_RING
#define IORING_UNREGISTER_PBUF_RING 23
#endif
#ifndef IORING_ACCEPT_MULTISHOT
#define IORING_ACCEPT_MULTISHOT (1U << 0)
#endif
#ifndef _NSIG
#define _NSIG 65
#endif

#define WING_URING_MAX_RINGS 256
#define WING_URING_MAX_PBUF_RINGS 256
#define WING_URING_INTERNAL_SENTINEL 0xFFFFFFFFFFFFFFFFULL

static inline void wing_cpu_pause(void) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ volatile("yield" ::: "memory");
#endif
}

typedef struct {
    int64_t tv_sec;
    long long tv_nsec;
} wing_kernel_timespec;

struct wing_uring_getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz;
    uint32_t min_wait_usec;
    uint64_t ts;
};

_Static_assert(sizeof(struct wing_uring_getevents_arg) == 24, "io_uring_getevents_arg must be 24B");

typedef struct {
    int32_t active;
    uint32_t refcount;
    int32_t sq_lock_init;
    pthread_mutex_t sq_lock;
    int32_t single_mmap;
    int64_t ring_fd;
    uint64_t ring_id;
    uint32_t setup_flags;
    uint32_t features;
    void *sq_ring_ptr;
    void *cq_ring_ptr;
    struct io_uring_sqe *sqes_ptr;
    size_t sq_ring_sz;
    size_t cq_ring_sz;
    size_t sqes_sz;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_ring_mask;
    uint32_t *sq_ring_entries;
    uint32_t *sq_flags;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_ring_mask;
    uint32_t *cq_ring_entries;
    struct io_uring_cqe *cqes;
    uint32_t wait_need;
    wing_kernel_timespec legacy_timeout_ts;
    uint8_t was_busy;
} wing_uring_mmap_ctx;

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t bid;
    uint16_t resv;
} wing_pbuf_desc;

typedef struct {
    union {
        struct {
            uint64_t resv1;
            uint32_t resv2;
            uint16_t resv3;
            uint16_t tail;
        };
        wing_pbuf_desc bufs[1];
    };
} wing_pbuf_ring_hdr;

typedef struct {
    int32_t active;
    uint32_t refcount;
    int64_t ring_fd;
    uint64_t ring_id;
    uint16_t bgid;
    uint32_t entries;
    uint32_t buf_size;
    wing_pbuf_ring_hdr *ring_ptr;
    size_t ring_map_sz;
    uint8_t *slab_ptr;
    size_t slab_map_sz;
} wing_pbuf_slot;

struct wing_uring_buf_reg {
    uint64_t ring_addr;
    uint32_t ring_entries;
    uint16_t bgid;
    uint16_t flags;
    uint64_t resv[3];
};

struct wing_uring_rsrc_register {
    uint32_t nr;
    uint32_t flags;
    uint64_t resv2;
    uint64_t data;
    uint64_t tags;
};

_Static_assert(sizeof(struct wing_uring_rsrc_register) == 32, "io_uring_rsrc_register must be 32B");

struct wing_uring_files_update {
    uint32_t offset;
    uint32_t resv;
    uint64_t fds;
};

_Static_assert(sizeof(struct wing_uring_files_update) == 16, "io_uring_files_update must be 16B");

static inline void sq_lock_acquire(wing_uring_mmap_ctx *ctx) {
    if ((ctx->setup_flags & IORING_SETUP_SINGLE_ISSUER) == 0) {
        pthread_mutex_lock(&ctx->sq_lock);
    }
}

static inline void sq_lock_release(wing_uring_mmap_ctx *ctx) {
    if ((ctx->setup_flags & IORING_SETUP_SINGLE_ISSUER) == 0) {
        pthread_mutex_unlock(&ctx->sq_lock);
    }
}

static wing_uring_mmap_ctx g_uring_rings[WING_URING_MAX_RINGS];
static wing_pbuf_slot g_pbuf_rings[WING_URING_MAX_PBUF_RINGS];
static pthread_mutex_t g_uring_lifecycle_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_uring_close_gen = 0;
static uint64_t g_uring_next_id = 0;

static __thread int64_t tls_ring_fd = -1;
static __thread wing_uring_mmap_ctx *tls_ring_ctx = NULL;
static __thread uint64_t tls_ring_gen = 0;

static wing_uring_mmap_ctx *acquire_uring_ctx(int64_t ring_fd) {
    if (ring_fd < 0 || ring_fd > (int64_t)INT_MAX) {
        return NULL;
    }
    uint64_t gen = __atomic_load_n(&g_uring_close_gen, __ATOMIC_ACQUIRE);
    wing_uring_mmap_ctx *cached = tls_ring_ctx;
    if (cached != NULL && tls_ring_fd == ring_fd && tls_ring_gen == gen &&
        __atomic_load_n(&cached->active, __ATOMIC_ACQUIRE) == 2 && cached->ring_fd == ring_fd) {
        __atomic_add_fetch(&cached->refcount, 1, __ATOMIC_ACQ_REL);
        if (__atomic_load_n(&cached->active, __ATOMIC_ACQUIRE) == 2 && cached->ring_fd == ring_fd &&
            cached->sqes_ptr != NULL) {
            return cached;
        }
        __atomic_sub_fetch(&cached->refcount, 1, __ATOMIC_ACQ_REL);
        tls_ring_ctx = NULL;
        tls_ring_fd = -1;
    }
    for (int i = 0; i < WING_URING_MAX_RINGS; i++) {
        wing_uring_mmap_ctx *cand = &g_uring_rings[i];
        if (__atomic_load_n(&cand->active, __ATOMIC_ACQUIRE) == 2 && cand->ring_fd == ring_fd) {
            __atomic_add_fetch(&cand->refcount, 1, __ATOMIC_ACQ_REL);
            if (__atomic_load_n(&cand->active, __ATOMIC_ACQUIRE) == 2 && cand->ring_fd == ring_fd &&
                cand->sqes_ptr != NULL) {
                tls_ring_fd = ring_fd;
                tls_ring_ctx = cand;
                tls_ring_gen = gen;
                return cand;
            }
            __atomic_sub_fetch(&cand->refcount, 1, __ATOMIC_ACQ_REL);
        }
    }
    return NULL;
}

static void release_uring_ctx(wing_uring_mmap_ctx *ctx) {
    if (ctx != NULL) {
        __atomic_sub_fetch(&ctx->refcount, 1, __ATOMIC_ACQ_REL);
    }
}

static wing_pbuf_slot *acquire_pbuf_slot(uint64_t handle) {
    if (handle == 0 || handle > WING_URING_MAX_PBUF_RINGS) {
        return NULL;
    }
    wing_pbuf_slot *ps = &g_pbuf_rings[handle - 1];
    if (__atomic_load_n(&ps->active, __ATOMIC_ACQUIRE) != 2) {
        return NULL;
    }
    __atomic_add_fetch(&ps->refcount, 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&ps->active, __ATOMIC_ACQUIRE) != 2) {
        __atomic_sub_fetch(&ps->refcount, 1, __ATOMIC_ACQ_REL);
        return NULL;
    }
    return ps;
}

static void release_pbuf_slot(wing_pbuf_slot *ps) {
    if (ps != NULL) {
        __atomic_sub_fetch(&ps->refcount, 1, __ATOMIC_ACQ_REL);
    }
}

static void unmap_uring_ctx(wing_uring_mmap_ctx *ctx) {
    if (!ctx) return;
    if (ctx->sqes_ptr && ctx->sqes_ptr != MAP_FAILED) {
        munmap(ctx->sqes_ptr, ctx->sqes_sz);
    }
    if (!ctx->single_mmap && ctx->cq_ring_ptr && ctx->cq_ring_ptr != MAP_FAILED) {
        munmap(ctx->cq_ring_ptr, ctx->cq_ring_sz);
    }
    if (ctx->sq_ring_ptr && ctx->sq_ring_ptr != MAP_FAILED) {
        munmap(ctx->sq_ring_ptr, ctx->sq_ring_sz);
    }
    size_t zero_off = offsetof(wing_uring_mmap_ctx, single_mmap);
    __builtin_memset((uint8_t *)ctx + zero_off, 0, sizeof(*ctx) - zero_off);
    ctx->ring_fd = -1;
    __atomic_store_n(&ctx->active, 0, __ATOMIC_RELEASE);
}

int32_t wing_uring_probe(void) {
    struct io_uring_params params;
    __builtin_memset(&params, 0, sizeof(params));
    long fd = syscall(__NR_io_uring_setup, 1, &params);
    if (fd < 0) {
        return -errno;
    }
    close((int)fd);
    return 0;
}

int64_t wing_uring_create(uint32_t entries, uint32_t flags) {
    if (entries == 0) {
        return -EINVAL;
    }
    int slot = -1;
    pthread_mutex_lock(&g_uring_lifecycle_lock);
    for (int i = 0; i < WING_URING_MAX_RINGS; i++) {
        if (__atomic_load_n(&g_uring_rings[i].active, __ATOMIC_ACQUIRE) == 0) {
            if (!g_uring_rings[i].sq_lock_init) {
                pthread_mutex_init(&g_uring_rings[i].sq_lock, NULL);
                g_uring_rings[i].sq_lock_init = 1;
            }
            __atomic_store_n(&g_uring_rings[i].active, 1, __ATOMIC_RELEASE);
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_uring_lifecycle_lock);
    if (slot < 0) {
        return -ENOMEM;
    }

    struct io_uring_params params;
    __builtin_memset(&params, 0, sizeof(params));
    params.flags = flags;
    long fd = syscall(__NR_io_uring_setup, entries, &params);
    if (fd < 0) {
        int err = errno ? errno : EINVAL;
        __atomic_store_n(&g_uring_rings[slot].active, 0, __ATOMIC_RELEASE);
        return -err;
    }

    wing_uring_mmap_ctx *ctx = &g_uring_rings[slot];
    size_t zero_off = offsetof(wing_uring_mmap_ctx, single_mmap);
    __builtin_memset((uint8_t *)ctx + zero_off, 0, sizeof(*ctx) - zero_off);
    ctx->ring_fd = (int64_t)fd;
    ctx->ring_id = __atomic_add_fetch(&g_uring_next_id, 1, __ATOMIC_RELAXED);
    ctx->setup_flags = params.flags;
    ctx->features = params.features;

    size_t sring_sz = params.sq_off.array + (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cring_sz = params.cq_off.cqes + (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
        ctx->single_mmap = 1;
    }
    ctx->sq_ring_sz = sring_sz;
    ctx->cq_ring_sz = cring_sz;
    ctx->sqes_sz = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);

    ctx->sq_ring_ptr =
        mmap(NULL, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, (int)fd, IORING_OFF_SQ_RING);
    if (ctx->sq_ring_ptr == MAP_FAILED) {
        int err = errno ? errno : ENOMEM;
        ctx->sq_ring_ptr = NULL;
        unmap_uring_ctx(ctx);
        close((int)fd);
        return -err;
    }

    if (ctx->single_mmap) {
        ctx->cq_ring_ptr = ctx->sq_ring_ptr;
    } else {
        ctx->cq_ring_ptr =
            mmap(NULL, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, (int)fd, IORING_OFF_CQ_RING);
        if (ctx->cq_ring_ptr == MAP_FAILED) {
            int err = errno ? errno : ENOMEM;
            ctx->cq_ring_ptr = NULL;
            unmap_uring_ctx(ctx);
            close((int)fd);
            return -err;
        }
    }

    ctx->sqes_ptr = (struct io_uring_sqe *)mmap(NULL, ctx->sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                                                (int)fd, IORING_OFF_SQES);
    if (ctx->sqes_ptr == MAP_FAILED) {
        int err = errno ? errno : ENOMEM;
        ctx->sqes_ptr = NULL;
        unmap_uring_ctx(ctx);
        close((int)fd);
        return -err;
    }

#ifdef MADV_DONTFORK
    (void)madvise(ctx->sqes_ptr, ctx->sqes_sz, MADV_DONTFORK);
    (void)madvise(ctx->sq_ring_ptr, ctx->sq_ring_sz, MADV_DONTFORK);
    if (!ctx->single_mmap) {
        (void)madvise(ctx->cq_ring_ptr, ctx->cq_ring_sz, MADV_DONTFORK);
    }
#endif

    uint8_t *sq_base = (uint8_t *)ctx->sq_ring_ptr;
    uint8_t *cq_base = (uint8_t *)ctx->cq_ring_ptr;
    ctx->sq_head = (uint32_t *)(sq_base + params.sq_off.head);
    ctx->sq_tail = (uint32_t *)(sq_base + params.sq_off.tail);
    ctx->sq_ring_mask = (uint32_t *)(sq_base + params.sq_off.ring_mask);
    ctx->sq_ring_entries = (uint32_t *)(sq_base + params.sq_off.ring_entries);
    ctx->sq_flags = (uint32_t *)(sq_base + params.sq_off.flags);
    ctx->sq_array = (uint32_t *)(sq_base + params.sq_off.array);
    ctx->cq_head = (uint32_t *)(cq_base + params.cq_off.head);
    ctx->cq_tail = (uint32_t *)(cq_base + params.cq_off.tail);
    ctx->cq_ring_mask = (uint32_t *)(cq_base + params.cq_off.ring_mask);
    ctx->cq_ring_entries = (uint32_t *)(cq_base + params.cq_off.ring_entries);
    ctx->cqes = (struct io_uring_cqe *)(cq_base + params.cq_off.cqes);

    for (uint32_t i = 0; i < params.sq_entries; i++) {
        ctx->sq_array[i] = i;
    }
    __atomic_store_n(&ctx->active, 2, __ATOMIC_RELEASE);
    return (int64_t)fd;
}

static int32_t wing_uring_enter_ext(int64_t ring_fd, uint32_t to_submit, uint32_t min_complete, uint32_t flags,
                                    const void *arg, size_t arg_sz) {
    long ret;
    do {
        ret = syscall(__NR_io_uring_enter, (int)ring_fd, to_submit, min_complete, flags, arg, arg_sz);
    } while (ret < 0 && errno == EINTR && min_complete == 0 && to_submit > 0);
    if (ret < 0) {
        return -errno;
    }
    return (int32_t)ret;
}

int32_t wing_uring_enter(int64_t ring_fd, uint32_t to_submit, uint32_t min_complete, uint32_t flags) {
    return wing_uring_enter_ext(ring_fd, to_submit, min_complete, flags, NULL, (size_t)(_NSIG / 8));
}

static uint32_t load_sq_head(const wing_uring_mmap_ctx *ctx) {
    if (ctx->setup_flags & IORING_SETUP_SQPOLL) {
        return __atomic_load_n(ctx->sq_head, __ATOMIC_ACQUIRE);
    }
    return __atomic_load_n(ctx->sq_head, __ATOMIC_RELAXED);
}

static int32_t flush_sq_ring(wing_uring_mmap_ctx *ctx) {
    uint32_t tail = *ctx->sq_tail;
    uint32_t head = load_sq_head(ctx);
    uint32_t to_submit = tail - head;
    if (to_submit == 0) {
        return 0;
    }
    if (ctx->setup_flags & IORING_SETUP_SQPOLL) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if ((__atomic_load_n(ctx->sq_flags, __ATOMIC_RELAXED) & IORING_SQ_NEED_WAKEUP) == 0) {
            return (int32_t)to_submit;
        }
        return wing_uring_enter_ext(ctx->ring_fd, to_submit, 0, IORING_ENTER_SQ_WAKEUP, NULL, (size_t)(_NSIG / 8));
    }
    uint32_t enter_flags = (ctx->setup_flags & IORING_SETUP_DEFER_TASKRUN) ? IORING_ENTER_GETEVENTS : 0;
    return wing_uring_enter_ext(ctx->ring_fd, to_submit, 0, enter_flags, NULL, (size_t)(_NSIG / 8));
}

static int32_t stage_sqes_ctx(wing_uring_mmap_ctx *ctx, wing_sqes_ro sqes, int32_t *out_flushed,
                              uint32_t *out_post_flush_tail) {
    if (out_flushed) *out_flushed = 0;
    uint32_t tail = *ctx->sq_tail;
    if (out_post_flush_tail) *out_post_flush_tail = tail;
    if (sqes.data == NULL || sqes.len <= 0) {
        return 0;
    }

    uint32_t head = load_sq_head(ctx);
    uint32_t mask = *ctx->sq_ring_mask;
    uint32_t ring_entries = *ctx->sq_ring_entries;
    int32_t total_staged = 0;
    int64_t flushed_acc = 0;
    uint32_t post_flush_tail = tail;

    for (int64_t i = 0; i < sqes.len; i++) {
        if ((tail - head) >= ring_entries) {
            __atomic_store_n(ctx->sq_tail, tail, __ATOMIC_RELEASE);
            int32_t frc = flush_sq_ring(ctx);
            if (frc < 0) {
                if ((ctx->setup_flags & IORING_SETUP_SQPOLL) == 0) {
                    __atomic_store_n(ctx->sq_tail, post_flush_tail, __ATOMIC_RELEASE);
                }
                if (out_flushed) {
                    *out_flushed = flushed_acc > INT32_MAX ? INT32_MAX : (int32_t)flushed_acc;
                }
                if (out_post_flush_tail) *out_post_flush_tail = post_flush_tail;
                return flushed_acc > 0 ? total_staged : frc;
            }
            post_flush_tail = tail;
            flushed_acc += (int64_t)frc;
            head = load_sq_head(ctx);
            if ((tail - head) >= ring_entries) {
                break;
            }
        }
        uint32_t idx = tail & mask;
        struct io_uring_sqe *sqe = &ctx->sqes_ptr[idx];
        const WING_URING_SQE *src = &sqes.data[i];
        __builtin_memset(sqe, 0, sizeof(*sqe));
        sqe->opcode = src->opcode;
        sqe->flags = src->flags;
        sqe->ioprio = src->ioprio;
        sqe->fd = src->fd;
        sqe->off = src->off;
        sqe->addr = src->addr;
        sqe->len = src->len;
        sqe->rw_flags = src->op_flags;
        sqe->user_data = src->user_data;
        sqe->buf_index = src->buf_index;
        if (src->opcode == IORING_OP_SPLICE) {
            sqe->splice_fd_in = src->splice_fd_in;
        }
        ctx->sq_array[idx] = idx;
        tail++;
        total_staged++;
    }

    __atomic_store_n(ctx->sq_tail, tail, __ATOMIC_RELEASE);
    if (out_flushed) {
        *out_flushed = flushed_acc > INT32_MAX ? INT32_MAX : (int32_t)flushed_acc;
    }
    if (out_post_flush_tail) *out_post_flush_tail = post_flush_tail;
    return total_staged;
}

int32_t wing_uring_stage_sqes(int64_t ring_fd, wing_sqes_ro sqes) {
    wing_uring_mmap_ctx *ctx = acquire_uring_ctx(ring_fd);
    if (!ctx) {
        return -EBADF;
    }
    sq_lock_acquire(ctx);
    int32_t staged = stage_sqes_ctx(ctx, sqes, NULL, NULL);
    sq_lock_release(ctx);
    release_uring_ctx(ctx);
    return staged;
}

int32_t wing_uring_submit_sqes(int64_t ring_fd, wing_sqes_ro sqes) {
    wing_uring_mmap_ctx *ctx = acquire_uring_ctx(ring_fd);
    if (!ctx) {
        return -EBADF;
    }
    if (sqes.data == NULL || sqes.len <= 0) {
        release_uring_ctx(ctx);
        return 0;
    }
    sq_lock_acquire(ctx);
    uint32_t saved_tail = *ctx->sq_tail;
    uint32_t saved_head = load_sq_head(ctx);
    uint32_t pre_pending = saved_tail - saved_head;
    int can_rollback = ((ctx->setup_flags & IORING_SETUP_SQPOLL) == 0);

    int32_t mid_flushed = 0;
    uint32_t post_flush_tail = saved_tail;
    int32_t staged = stage_sqes_ctx(ctx, sqes, &mid_flushed, &post_flush_tail);
    if (staged <= 0) {
        sq_lock_release(ctx);
        release_uring_ctx(ctx);
        return staged;
    }
    int64_t mid_new = (int64_t)mid_flushed > (int64_t)pre_pending ? (int64_t)mid_flushed - (int64_t)pre_pending : 0;
    int32_t rc = flush_sq_ring(ctx);
    if (rc < 0) {
        if (can_rollback) {
            __atomic_store_n(ctx->sq_tail, post_flush_tail, __ATOMIC_RELEASE);
        }
        if (mid_new > 0) {
            sq_lock_release(ctx);
            release_uring_ctx(ctx);
            return mid_new < (int64_t)staged ? (int32_t)mid_new : staged;
        }
        sq_lock_release(ctx);
        release_uring_ctx(ctx);
        return rc;
    }
    int64_t total_flushed = (int64_t)mid_flushed + (int64_t)rc;
    int64_t new_submitted = total_flushed > (int64_t)pre_pending ? total_flushed - (int64_t)pre_pending : 0;
    sq_lock_release(ctx);
    release_uring_ctx(ctx);
    return new_submitted < (int64_t)staged ? (int32_t)new_submitted : staged;
}

static inline int cq_ring_needs_flush(const wing_uring_mmap_ctx *ctx) {
    return (__atomic_load_n(ctx->sq_flags, __ATOMIC_RELAXED) & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0;
}

static int32_t drain_cqes_only(wing_uring_mmap_ctx *ctx, WING_URING_CQE *dst, int64_t cap, int32_t *out_skipped) {
    int32_t count = 0;
    int32_t skipped = 0;
    uint32_t head = *ctx->cq_head;
    uint32_t tail = __atomic_load_n(ctx->cq_tail, __ATOMIC_ACQUIRE);
    uint32_t mask = *ctx->cq_ring_mask;

    while (head != tail && count < cap) {
        struct io_uring_cqe *cqe = &ctx->cqes[head & mask];
        head++;
        if (cqe->user_data == WING_URING_INTERNAL_SENTINEL) {
            skipped++;
            continue;
        }
        dst[count].user_data = cqe->user_data;
        dst[count].res = cqe->res;
        dst[count].flags = cqe->flags;
        count++;
    }
    __atomic_store_n(ctx->cq_head, head, __ATOMIC_RELEASE);
    if (out_skipped) *out_skipped = skipped;
    return count;
}

static int32_t drain_cqes_nonblocking(wing_uring_mmap_ctx *ctx, WING_URING_CQE *dst, int64_t cap) {
    int32_t count = drain_cqes_only(ctx, dst, cap, NULL);
    if (count == 0 && cq_ring_needs_flush(ctx)) {
        (void)wing_uring_enter_ext(ctx->ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, (size_t)(_NSIG / 8));
        count = drain_cqes_only(ctx, dst, cap, NULL);
    }
    return count;
}

int32_t wing_uring_wait_cqes(int64_t ring_fd, wing_cqes_rw cqes, uint32_t min_complete, int64_t timeout_ns) {
    wing_uring_mmap_ctx *ctx = acquire_uring_ctx(ring_fd);
    if (!ctx) {
        return -EBADF;
    }
    if (cqes.data == NULL || cqes.len <= 0) {
        release_uring_ctx(ctx);
        return 0;
    }

    int32_t got = drain_cqes_only(ctx, cqes.data, cqes.len, NULL);
    int is_single = (ctx->setup_flags & IORING_SETUP_SINGLE_ISSUER) != 0;
    sq_lock_acquire(ctx);
    uint32_t pending = *ctx->sq_tail - load_sq_head(ctx);
    if ((uint32_t)got >= min_complete || min_complete == 0 || timeout_ns == 0) {
        if (pending > 0) {
            if ((ctx->setup_flags & IORING_SETUP_SQPOLL) != 0) {
                (void)flush_sq_ring(ctx);
            } else {
                uint32_t f_flags = 0;
                if ((ctx->setup_flags & IORING_SETUP_DEFER_TASKRUN) != 0 || cq_ring_needs_flush(ctx)) {
                    f_flags |= IORING_ENTER_GETEVENTS;
                }
                (void)wing_uring_enter_ext(ctx->ring_fd, pending, 0, f_flags, NULL, (size_t)(_NSIG / 8));
            }
            sq_lock_release(ctx);
            if (got < cqes.len) {
                got += drain_cqes_only(ctx, cqes.data + got, cqes.len - got, NULL);
            }
        } else {
            sq_lock_release(ctx);
            if (got < cqes.len && cq_ring_needs_flush(ctx)) {
                (void)wing_uring_enter_ext(ctx->ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, (size_t)(_NSIG / 8));
                got += drain_cqes_only(ctx, cqes.data + got, cqes.len - got, NULL);
            }
        }
        if (got > 0) {
            ctx->was_busy = 1;
        }
        release_uring_ctx(ctx);
        return got;
    }

    if (!is_single && ctx->was_busy && got == 0 && pending == 0) {
        sq_lock_release(ctx);
        for (int spin = 0; spin < 1024; spin++) {
            if (__atomic_load_n(ctx->cq_tail, __ATOMIC_ACQUIRE) != *ctx->cq_head || cq_ring_needs_flush(ctx)) {
                got = drain_cqes_nonblocking(ctx, cqes.data, cqes.len);
                if (got > 0) {
                    release_uring_ctx(ctx);
                    return got;
                }
            }
            wing_cpu_pause();
        }
        sq_lock_acquire(ctx);
    }

    uint32_t need = min_complete - (uint32_t)got;
    if ((int64_t)need > cqes.len - got) {
        need = (uint32_t)(cqes.len - got);
    }
    uint32_t cq_cap = ctx->cq_ring_entries ? *ctx->cq_ring_entries : need;
    if (cq_cap > 0 && need > cq_cap) {
        need = cq_cap;
    }

    if (timeout_ns >= 0 && !(ctx->features & IORING_FEAT_EXT_ARG)) {
        uint32_t tail = *ctx->sq_tail;
        uint32_t head = load_sq_head(ctx);
        if ((tail - head) >= *ctx->sq_ring_entries) {
            (void)flush_sq_ring(ctx);
            head = load_sq_head(ctx);
        }
        if ((tail - head) < *ctx->sq_ring_entries) {
            ctx->legacy_timeout_ts.tv_sec = timeout_ns / 1000000000LL;
            ctx->legacy_timeout_ts.tv_nsec = timeout_ns % 1000000000LL;
            uint32_t idx = tail & (*ctx->sq_ring_mask);
            struct io_uring_sqe *sqe = &ctx->sqes_ptr[idx];
            __builtin_memset(sqe, 0, sizeof(*sqe));
            sqe->opcode = IORING_OP_TIMEOUT;
            sqe->fd = -1;
            sqe->off = need;
            sqe->addr = (uint64_t)(uintptr_t)&ctx->legacy_timeout_ts;
            sqe->len = 1;
            sqe->user_data = WING_URING_INTERNAL_SENTINEL;
            ctx->sq_array[idx] = idx;
            __atomic_store_n(ctx->sq_tail, tail + 1, __ATOMIC_RELEASE);
        }
    }

    uint32_t to_submit = *ctx->sq_tail - load_sq_head(ctx);
    uint32_t enter_flags = IORING_ENTER_GETEVENTS;
    if ((ctx->setup_flags & IORING_SETUP_SQPOLL) != 0) {
        if (to_submit > 0) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            if ((__atomic_load_n(ctx->sq_flags, __ATOMIC_RELAXED) & IORING_SQ_NEED_WAKEUP) != 0) {
                enter_flags |= IORING_ENTER_SQ_WAKEUP;
            } else {
                to_submit = 0;
            }
        }
    }
    sq_lock_release(ctx);

    int32_t rc = 0;
    uint32_t cur_submit = to_submit;
    for (int retry = 0; retry < 4; retry++) {
        if (__atomic_load_n(&ctx->active, __ATOMIC_ACQUIRE) != 2) {
            release_uring_ctx(ctx);
            return got;
        }
        __atomic_add_fetch(&ctx->wait_need, need, __ATOMIC_ACQ_REL);
        if (timeout_ns >= 0 && (ctx->features & IORING_FEAT_EXT_ARG)) {
            wing_kernel_timespec ts;
            ts.tv_sec = timeout_ns / 1000000000LL;
            ts.tv_nsec = timeout_ns % 1000000000LL;
            struct wing_uring_getevents_arg arg;
            __builtin_memset(&arg, 0, sizeof(arg));
            arg.sigmask_sz = _NSIG / 8;
            arg.ts = (uint64_t)(uintptr_t)&ts;
            rc = wing_uring_enter_ext(ring_fd, cur_submit, need, enter_flags | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
        } else {
            rc = wing_uring_enter_ext(ring_fd, cur_submit, need, enter_flags, NULL, (size_t)(_NSIG / 8));
        }
        __atomic_sub_fetch(&ctx->wait_need, need, __ATOMIC_ACQ_REL);
        cur_submit = 0;
        enter_flags = IORING_ENTER_GETEVENTS;

        if (rc < 0 && rc != -ETIME && rc != -EINTR && rc != -EAGAIN) {
            release_uring_ctx(ctx);
            return got > 0 ? got : rc;
        }

        int32_t skipped = 0;
        got += drain_cqes_only(ctx, cqes.data + got, cqes.len - got, &skipped);
        if (got > 0 || skipped == 0 || rc < 0) {
            break;
        }
    }
    ctx->was_busy = (got > 0) ? 1 : 0;
    release_uring_ctx(ctx);
    return got;
}

int32_t wing_uring_submit_and_wait_cqes(int64_t ring_fd, wing_sqes_ro sqes, wing_cqes_rw cqes, uint32_t min_complete,
                                        int64_t timeout_ns) {
    if (sqes.data != NULL && sqes.len > 0) {
        int32_t staged = wing_uring_stage_sqes(ring_fd, sqes);
        if (staged < 0) {
            return staged;
        }
    }
    return wing_uring_wait_cqes(ring_fd, cqes, min_complete, timeout_ns);
}

static int32_t wing_uring_register(int64_t ring_fd, uint32_t opcode, const void *arg, uint32_t nr_args) {
    long ret = syscall(__NR_io_uring_register, (int)ring_fd, opcode, arg, nr_args);
    if (ret < 0) {
        return -errno;
    }
    return (int32_t)ret;
}

int32_t wing_uring_register_buffers(int64_t ring_fd, wing_iovecs_ro iovecs) {
    if (ring_fd < 0 || iovecs.data == NULL || iovecs.len <= 0 || iovecs.len > 1024) {
        return -EINVAL;
    }
    struct iovec stack_iov[64];
    struct iovec *iov_ptr = stack_iov;
    size_t map_sz = 0;
    if (iovecs.len > 64) {
        map_sz = (size_t)iovecs.len * sizeof(struct iovec);
        void *mem = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            return -ENOMEM;
        }
        iov_ptr = (struct iovec *)mem;
    }
    for (int64_t i = 0; i < iovecs.len; i++) {
        iov_ptr[i].iov_base = (void *)(uintptr_t)iovecs.data[i].iov_base;
        iov_ptr[i].iov_len = (size_t)iovecs.data[i].iov_len;
    }
    int32_t rc = wing_uring_register(ring_fd, IORING_REGISTER_BUFFERS, iov_ptr, (uint32_t)iovecs.len);
    if (map_sz > 0) {
        munmap(iov_ptr, map_sz);
    }
    return rc;
}

int32_t wing_uring_unregister_buffers(int64_t ring_fd) {
    return wing_uring_register(ring_fd, IORING_UNREGISTER_BUFFERS, NULL, 0);
}

int32_t wing_uring_register_files(int64_t ring_fd, const int32_t *fds, uint32_t count) {
    if (ring_fd < 0 || fds == NULL || count == 0 || count > 32768U) {
        return -EINVAL;
    }
    return wing_uring_register(ring_fd, IORING_REGISTER_FILES, fds, count);
}

int32_t wing_uring_register_files_sparse(int64_t ring_fd, uint32_t nr_slots) {
    if (ring_fd < 0 || nr_slots == 0 || nr_slots > 32768U) {
        return -EINVAL;
    }
    struct wing_uring_rsrc_register reg;
    __builtin_memset(&reg, 0, sizeof(reg));
    reg.nr = nr_slots;
    reg.flags = IORING_RSRC_REGISTER_SPARSE;
    int32_t rc = wing_uring_register(ring_fd, IORING_REGISTER_FILES2, &reg, (uint32_t)sizeof(reg));
    if (rc == 0 || rc != -EINVAL) {
        return rc;
    }
    int32_t stack_fds[1024];
    int32_t *fds = stack_fds;
    size_t map_sz = 0;
    if (nr_slots > 1024U) {
        map_sz = (size_t)nr_slots * sizeof(int32_t);
        void *mem = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            return -ENOMEM;
        }
        fds = (int32_t *)mem;
    }
    for (uint32_t i = 0; i < nr_slots; i++) {
        fds[i] = -1;
    }
    rc = wing_uring_register(ring_fd, IORING_REGISTER_FILES, fds, nr_slots);
    if (map_sz > 0) {
        munmap(fds, map_sz);
    }
    return rc;
}

int32_t wing_uring_register_files_update(int64_t ring_fd, uint32_t offset, wing_i32s_ro fds) {
    if (ring_fd < 0 || fds.data == NULL || fds.len <= 0 || fds.len > 32768) {
        return -EINVAL;
    }
    struct wing_uring_files_update up;
    __builtin_memset(&up, 0, sizeof(up));
    up.offset = offset;
    up.fds = (uint64_t)(uintptr_t)fds.data;
    return wing_uring_register(ring_fd, IORING_REGISTER_FILES_UPDATE, &up, (uint32_t)fds.len);
}

int32_t wing_uring_unregister_files(int64_t ring_fd) {
    if (ring_fd < 0) return -EINVAL;
    return wing_uring_register(ring_fd, IORING_UNREGISTER_FILES, NULL, 0);
}

int32_t wing_uring_has_fast_poll(int64_t ring_fd) {
    wing_uring_mmap_ctx *ctx = acquire_uring_ctx(ring_fd);
    if (ctx) {
        int32_t res = (ctx->features & IORING_FEAT_FAST_POLL) != 0 ? 1 : 0;
        release_uring_ctx(ctx);
        return res;
    }
    struct io_uring_params params;
    __builtin_memset(&params, 0, sizeof(params));
    long fd = syscall(__NR_io_uring_setup, 1, &params);
    if (fd < 0) return 0;
    close((int)fd);
    return (params.features & IORING_FEAT_FAST_POLL) != 0 ? 1 : 0;
}

int32_t wing_uring_register_pbuf_ring(int64_t ring_fd, uint64_t ring_addr, uint32_t ring_entries, uint16_t bgid) {
    struct wing_uring_buf_reg reg;
    __builtin_memset(&reg, 0, sizeof(reg));
    reg.ring_addr = ring_addr;
    reg.ring_entries = ring_entries;
    reg.bgid = bgid;
    return wing_uring_register(ring_fd, IORING_REGISTER_PBUF_RING, &reg, 1);
}

int32_t wing_uring_alloc_pbuf_ring(int64_t ring_fd, uint16_t bgid, uint32_t entries, uint32_t buf_size,
                                   uint64_t *out_handle) {
    if (ring_fd < 0 || entries == 0 || entries > 32768 || (entries & (entries - 1)) != 0 || buf_size == 0 ||
        !out_handle) {
        return -EINVAL;
    }
    *out_handle = 0;
    size_t ring_sz = 0;
    size_t slab_sz = 0;
    if (__builtin_mul_overflow((size_t)entries, sizeof(wing_pbuf_desc), &ring_sz) ||
        __builtin_mul_overflow((size_t)entries, (size_t)buf_size, &slab_sz)) {
        return -ENOMEM;
    }
    wing_uring_mmap_ctx *uctx = acquire_uring_ctx(ring_fd);
    if (!uctx) {
        return -EBADF;
    }
    uint64_t owner_ring_id = uctx->ring_id;

    int slot = -1;
    pthread_mutex_lock(&g_uring_lifecycle_lock);
    for (int i = 0; i < WING_URING_MAX_PBUF_RINGS; i++) {
        if (__atomic_load_n(&g_pbuf_rings[i].active, __ATOMIC_ACQUIRE) == 0) {
            __atomic_store_n(&g_pbuf_rings[i].active, 1, __ATOMIC_RELEASE);
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_uring_lifecycle_lock);
    if (slot < 0) {
        release_uring_ctx(uctx);
        return -ENOMEM;
    }

    if (ring_sz < 4096) ring_sz = 4096;

    void *ring_mem = mmap(NULL, ring_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ring_mem == MAP_FAILED) {
        __atomic_store_n(&g_pbuf_rings[slot].active, 0, __ATOMIC_RELEASE);
        release_uring_ctx(uctx);
        return -ENOMEM;
    }
    void *slab_mem = mmap(NULL, slab_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (slab_mem == MAP_FAILED) {
        munmap(ring_mem, ring_sz);
        __atomic_store_n(&g_pbuf_rings[slot].active, 0, __ATOMIC_RELEASE);
        release_uring_ctx(uctx);
        return -ENOMEM;
    }

    wing_pbuf_ring_hdr *hdr = (wing_pbuf_ring_hdr *)ring_mem;
    __builtin_memset(hdr, 0, ring_sz);
    uint8_t *slab = (uint8_t *)slab_mem;
    for (uint32_t i = 0; i < entries; i++) {
        hdr->bufs[i].addr = (uint64_t)(uintptr_t)(slab + (size_t)i * (size_t)buf_size);
        hdr->bufs[i].len = buf_size;
        hdr->bufs[i].bid = (uint16_t)i;
    }
    __atomic_store_n(&hdr->tail, (uint16_t)entries, __ATOMIC_RELEASE);

    int32_t rc = wing_uring_register_pbuf_ring(ring_fd, (uint64_t)(uintptr_t)hdr, entries, bgid);
    if (rc < 0) {
        munmap(slab_mem, slab_sz);
        munmap(ring_mem, ring_sz);
        __atomic_store_n(&g_pbuf_rings[slot].active, 0, __ATOMIC_RELEASE);
        release_uring_ctx(uctx);
        return rc;
    }

    wing_pbuf_slot *ps = &g_pbuf_rings[slot];
    ps->ring_fd = ring_fd;
    ps->ring_id = owner_ring_id;
    ps->bgid = bgid;
    ps->entries = entries;
    ps->buf_size = buf_size;
    ps->ring_ptr = hdr;
    ps->ring_map_sz = ring_sz;
    ps->slab_ptr = slab;
    ps->slab_map_sz = slab_sz;
    __atomic_store_n(&ps->active, 2, __ATOMIC_RELEASE);
    release_uring_ctx(uctx);
    *out_handle = (uint64_t)(slot + 1);
    return 0;
}

#ifndef IORING_OP_ASYNC_CANCEL
#define IORING_OP_ASYNC_CANCEL 14
#endif
#ifndef IORING_ASYNC_CANCEL_ALL
#define IORING_ASYNC_CANCEL_ALL (1U << 0)
#endif
#ifndef IORING_ASYNC_CANCEL_ANY
#define IORING_ASYNC_CANCEL_ANY (1U << 2)
#endif

static void free_pbuf_slot_internal(wing_pbuf_slot *ps, int ignore_busy) {
    struct wing_uring_buf_reg reg;
    __builtin_memset(&reg, 0, sizeof(reg));
    reg.bgid = ps->bgid;
    int32_t rc = wing_uring_register(ps->ring_fd, IORING_UNREGISTER_PBUF_RING, &reg, 1);
    if (rc == -EBUSY && !ignore_busy) {
        __atomic_store_n(&ps->active, 2, __ATOMIC_RELEASE);
        return;
    }

    while (__atomic_load_n(&ps->refcount, __ATOMIC_ACQUIRE) != 0) {
        wing_cpu_pause();
    }

    if (ps->slab_ptr) munmap(ps->slab_ptr, ps->slab_map_sz);
    if (ps->ring_ptr) munmap(ps->ring_ptr, ps->ring_map_sz);
    size_t zero_off = offsetof(wing_pbuf_slot, ring_fd);
    __builtin_memset((uint8_t *)ps + zero_off, 0, sizeof(*ps) - zero_off);
    __atomic_store_n(&ps->active, 0, __ATOMIC_RELEASE);
}

void wing_uring_free_pbuf_ring(uint64_t handle) {
    if (handle == 0 || handle > WING_URING_MAX_PBUF_RINGS) return;
    wing_pbuf_slot *ps = &g_pbuf_rings[handle - 1];
    wing_uring_mmap_ctx *uctx = NULL;
    pthread_mutex_lock(&g_uring_lifecycle_lock);
    if (__atomic_load_n(&ps->active, __ATOMIC_ACQUIRE) != 2) {
        pthread_mutex_unlock(&g_uring_lifecycle_lock);
        return;
    }
    for (int i = 0; i < WING_URING_MAX_RINGS; i++) {
        if (__atomic_load_n(&g_uring_rings[i].active, __ATOMIC_ACQUIRE) == 2 &&
            g_uring_rings[i].ring_id == ps->ring_id) {
            uctx = &g_uring_rings[i];
            __atomic_add_fetch(&uctx->refcount, 1, __ATOMIC_ACQ_REL);
            break;
        }
    }
    if (!uctx) {
        // Owning ring is already closing; wing_uring_close will reclaim this slot after draining refcount.
        pthread_mutex_unlock(&g_uring_lifecycle_lock);
        return;
    }
    __atomic_store_n(&ps->active, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_uring_lifecycle_lock);
    free_pbuf_slot_internal(ps, 0);
    release_uring_ctx(uctx);
}

int32_t wing_uring_read_pbuf(uint64_t handle, uint16_t bid, int32_t len, wing_uring_bytes_rw dst) {
    if (len < 0 || !dst.data || dst.len < 0) {
        return -EINVAL;
    }
    wing_pbuf_slot *ps = acquire_pbuf_slot(handle);
    if (!ps || (uint32_t)bid >= ps->entries) {
        release_pbuf_slot(ps);
        return -EINVAL;
    }
    int32_t copy_n = len;
    if ((uint32_t)copy_n > ps->buf_size) copy_n = (int32_t)ps->buf_size;
    if ((int64_t)copy_n > dst.len) copy_n = (int32_t)dst.len;
    if (copy_n > 0) {
        __builtin_memcpy(dst.data, ps->slab_ptr + (size_t)bid * (size_t)ps->buf_size, (size_t)copy_n);
    }
    release_pbuf_slot(ps);
    return copy_n;
}

uint64_t wing_uring_pbuf_addr(uint64_t handle, uint16_t bid) {
    wing_pbuf_slot *ps = acquire_pbuf_slot(handle);
    if (!ps || (uint32_t)bid >= ps->entries || ps->slab_ptr == NULL) {
        release_pbuf_slot(ps);
        return 0;
    }
    uint64_t addr = (uint64_t)(uintptr_t)(ps->slab_ptr + (size_t)bid * (size_t)ps->buf_size);
    release_pbuf_slot(ps);
    return addr;
}

void wing_uring_recycle_pbuf(uint64_t handle, uint16_t bid) {
    wing_pbuf_slot *ps = acquire_pbuf_slot(handle);
    if (!ps || (uint32_t)bid >= ps->entries) {
        release_pbuf_slot(ps);
        return;
    }

    wing_pbuf_ring_hdr *hdr = ps->ring_ptr;
    uint16_t tail = __atomic_load_n(&hdr->tail, __ATOMIC_RELAXED);
    uint32_t idx = (uint32_t)tail & (ps->entries - 1);
    hdr->bufs[idx].addr = (uint64_t)(uintptr_t)(ps->slab_ptr + (size_t)bid * (size_t)ps->buf_size);
    hdr->bufs[idx].len = ps->buf_size;
    hdr->bufs[idx].bid = bid;
    // NOTE: Never touch hdr->bufs[idx].resv — bufs[0].resv is overlaid with hdr->tail in struct io_uring_buf_ring!
    __atomic_store_n(&hdr->tail, (uint16_t)(tail + 1), __ATOMIC_RELEASE);
    release_pbuf_slot(ps);
}

void wing_uring_recycle_pbuf_batch(uint64_t handle, wing_u16s_ro bids) {
    if (bids.data == NULL || bids.len <= 0) {
        return;
    }
    wing_pbuf_slot *ps = acquire_pbuf_slot(handle);
    if (!ps) {
        return;
    }
    wing_pbuf_ring_hdr *hdr = ps->ring_ptr;
    uint32_t mask = ps->entries - 1;
    uint16_t tail = __atomic_load_n(&hdr->tail, __ATOMIC_RELAXED);
    uint16_t added = 0;
    for (int64_t i = 0; i < bids.len; i++) {
        uint16_t bid = bids.data[i];
        if ((uint32_t)bid >= ps->entries) {
            continue;
        }
        uint32_t idx = (uint32_t)(uint16_t)(tail + added) & mask;
        hdr->bufs[idx].addr = (uint64_t)(uintptr_t)(ps->slab_ptr + (size_t)bid * (size_t)ps->buf_size);
        hdr->bufs[idx].len = ps->buf_size;
        hdr->bufs[idx].bid = bid;
        added++;
    }
    if (added > 0) {
        // NOTE: Never touch hdr->bufs[idx].resv — bufs[0].resv is overlaid with hdr->tail in struct io_uring_buf_ring!
        __atomic_store_n(&hdr->tail, (uint16_t)(tail + added), __ATOMIC_RELEASE);
    }
    release_pbuf_slot(ps);
}

void wing_uring_close(int64_t ring_fd) {
    if (ring_fd < 0 || ring_fd > (int64_t)INT_MAX) return;

    wing_uring_mmap_ctx *closing_ctx = NULL;
    uint64_t closing_ring_id = 0;
    int already_closing = 0;
    uint8_t claimed_pbuf[WING_URING_MAX_PBUF_RINGS];
    __builtin_memset(claimed_pbuf, 0, sizeof(claimed_pbuf));
    int has_claimed_pbuf = 0;

    pthread_mutex_lock(&g_uring_lifecycle_lock);
    for (int i = 0; i < WING_URING_MAX_RINGS; i++) {
        int32_t st = __atomic_load_n(&g_uring_rings[i].active, __ATOMIC_ACQUIRE);
        if (st != 0 && g_uring_rings[i].ring_fd == ring_fd) {
            if (st == 1) {
                already_closing = 1;
            } else {
                __atomic_store_n(&g_uring_rings[i].active, 1, __ATOMIC_RELEASE);
                closing_ctx = &g_uring_rings[i];
                closing_ring_id = closing_ctx->ring_id;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_uring_lifecycle_lock);

    if (already_closing || closing_ctx == NULL) {
        return;
    }

    // Drain all active callers referencing closing_ctx (including concurrent pbuf alloc/free).
    // If waiters are parked in wait_cqes, cancel and inject enough internal NOP CQEs to wake any min_complete.
    if (closing_ctx != NULL) {
        (void)__atomic_add_fetch(&g_uring_close_gen, 1, __ATOMIC_ACQ_REL);
        int cancel_sent = 0;
        for (uint32_t wait_try = 0; __atomic_load_n(&closing_ctx->refcount, __ATOMIC_ACQUIRE) != 0; wait_try++) {
            if (wait_try >= 64U && (wait_try % 64U) == 0U && closing_ctx->sqes_ptr != NULL &&
                closing_ctx->sqes_ptr != MAP_FAILED) {
                pthread_mutex_lock(&closing_ctx->sq_lock);
                uint32_t tail = *closing_ctx->sq_tail;
                uint32_t head = load_sq_head(closing_ctx);
                uint32_t ring_entries = *closing_ctx->sq_ring_entries;
                if ((tail - head) >= ring_entries) {
                    (void)flush_sq_ring(closing_ctx);
                    head = load_sq_head(closing_ctx);
                }
                if (!cancel_sent && (tail - head) < ring_entries) {
                    uint32_t idx = tail & (*closing_ctx->sq_ring_mask);
                    struct io_uring_sqe *sqe = &closing_ctx->sqes_ptr[idx];
                    __builtin_memset(sqe, 0, sizeof(*sqe));
                    sqe->opcode = IORING_OP_ASYNC_CANCEL;
                    sqe->rw_flags = IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_ALL;
                    sqe->user_data = WING_URING_INTERNAL_SENTINEL;
                    closing_ctx->sq_array[idx] = idx;
                    tail++;
                    cancel_sent = 1;
                }
                uint32_t target_nops = __atomic_load_n(&closing_ctx->wait_need, __ATOMIC_ACQUIRE);
                if (target_nops == 0U) target_nops = 1U;
                uint32_t sent_nops = 0;
                while (sent_nops < target_nops) {
                    if ((tail - head) >= ring_entries) {
                        __atomic_store_n(closing_ctx->sq_tail, tail, __ATOMIC_RELEASE);
                        if (flush_sq_ring(closing_ctx) < 0) break;
                        head = load_sq_head(closing_ctx);
                        if ((tail - head) >= ring_entries) break;
                    }
                    uint32_t nop_idx = tail & (*closing_ctx->sq_ring_mask);
                    struct io_uring_sqe *nop_sqe = &closing_ctx->sqes_ptr[nop_idx];
                    __builtin_memset(nop_sqe, 0, sizeof(*nop_sqe));
                    nop_sqe->opcode = IORING_OP_NOP;
                    nop_sqe->user_data = WING_URING_INTERNAL_SENTINEL;
                    closing_ctx->sq_array[nop_idx] = nop_idx;
                    tail++;
                    sent_nops++;
                }
                __atomic_store_n(closing_ctx->sq_tail, tail, __ATOMIC_RELEASE);
                (void)flush_sq_ring(closing_ctx);
                pthread_mutex_unlock(&closing_ctx->sq_lock);
            }
            sched_yield();
        }
    }

    if (closing_ring_id != 0) {
        pthread_mutex_lock(&g_uring_lifecycle_lock);
        for (int i = 0; i < WING_URING_MAX_PBUF_RINGS; i++) {
            if (__atomic_load_n(&g_pbuf_rings[i].active, __ATOMIC_ACQUIRE) == 2 &&
                g_pbuf_rings[i].ring_id == closing_ring_id) {
                __atomic_store_n(&g_pbuf_rings[i].active, 1, __ATOMIC_RELEASE);
                claimed_pbuf[i] = 1;
                has_claimed_pbuf = 1;
            }
        }
        pthread_mutex_unlock(&g_uring_lifecycle_lock);
    }

    if (closing_ctx != NULL && closing_ctx->sqes_ptr != NULL && closing_ctx->sqes_ptr != MAP_FAILED) {
        uint32_t tail = *closing_ctx->sq_tail;
        uint32_t head = load_sq_head(closing_ctx);
        uint32_t ring_entries = *closing_ctx->sq_ring_entries;
        if ((tail - head) >= ring_entries) {
            (void)flush_sq_ring(closing_ctx);
            head = load_sq_head(closing_ctx);
        }
        if ((tail - head) < ring_entries) {
            uint32_t idx = tail & (*closing_ctx->sq_ring_mask);
            struct io_uring_sqe *sqe = &closing_ctx->sqes_ptr[idx];
            __builtin_memset(sqe, 0, sizeof(*sqe));
            sqe->opcode = IORING_OP_ASYNC_CANCEL;
            sqe->rw_flags = IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_ALL;
            sqe->user_data = WING_URING_INTERNAL_SENTINEL;
            closing_ctx->sq_array[idx] = idx;
            __atomic_store_n(closing_ctx->sq_tail, tail + 1, __ATOMIC_RELEASE);
            (void)flush_sq_ring(closing_ctx);
        }
        WING_URING_CQE drain_buf[64];
        for (int pass = 0; pass < 8; pass++) {
            int32_t drained = drain_cqes_nonblocking(closing_ctx, drain_buf, 64);
            if (drained <= 0) break;
        }
    }

    // Unregister claimed PBUF_RING slots owned strictly by closing_ring_id BEFORE closing ring_fd.
    if (has_claimed_pbuf) {
        for (int i = 0; i < WING_URING_MAX_PBUF_RINGS; i++) {
            if (!claimed_pbuf[i]) continue;
            struct wing_uring_buf_reg reg;
            __builtin_memset(&reg, 0, sizeof(reg));
            reg.bgid = g_pbuf_rings[i].bgid;
            (void)wing_uring_register(ring_fd, IORING_UNREGISTER_PBUF_RING, &reg, 1);
        }
    }

    // Close the ring fd before unmapping SQ/CQ/SQE rings and PBUF_RING slabs so the
    // kernel tears down internal ring references first.
    close((int)ring_fd);

    if (has_claimed_pbuf) {
        for (int i = 0; i < WING_URING_MAX_PBUF_RINGS; i++) {
            if (!claimed_pbuf[i]) continue;
            while (__atomic_load_n(&g_pbuf_rings[i].refcount, __ATOMIC_ACQUIRE) != 0) {
                sched_yield();
            }
            if (g_pbuf_rings[i].slab_ptr) munmap(g_pbuf_rings[i].slab_ptr, g_pbuf_rings[i].slab_map_sz);
            if (g_pbuf_rings[i].ring_ptr) munmap(g_pbuf_rings[i].ring_ptr, g_pbuf_rings[i].ring_map_sz);
            size_t zero_off = offsetof(wing_pbuf_slot, ring_fd);
            __builtin_memset((uint8_t *)&g_pbuf_rings[i] + zero_off, 0, sizeof(g_pbuf_rings[i]) - zero_off);
            __atomic_store_n(&g_pbuf_rings[i].active, 0, __ATOMIC_RELEASE);
        }
    }

    if (closing_ctx != NULL) {
        unmap_uring_ctx(closing_ctx);
    }
}

#else

#ifndef ENOSYS
#define ENOSYS 38
#endif

// Non-Linux platform stubs
int32_t wing_uring_probe(void) { return -ENOSYS; }
int64_t wing_uring_create(uint32_t entries, uint32_t flags) {
    (void)entries;
    (void)flags;
    return -ENOSYS;
}
int32_t wing_uring_stage_sqes(int64_t ring_fd, wing_sqes_ro sqes) {
    (void)ring_fd;
    (void)sqes;
    return -ENOSYS;
}
int32_t wing_uring_submit_sqes(int64_t ring_fd, wing_sqes_ro sqes) {
    (void)ring_fd;
    (void)sqes;
    return -ENOSYS;
}
int32_t wing_uring_wait_cqes(int64_t ring_fd, wing_cqes_rw cqes, uint32_t min_complete, int64_t timeout_ns) {
    (void)ring_fd;
    (void)cqes;
    (void)min_complete;
    (void)timeout_ns;
    return -ENOSYS;
}
int32_t wing_uring_submit_and_wait_cqes(int64_t ring_fd, wing_sqes_ro sqes, wing_cqes_rw cqes, uint32_t min_complete,
                                        int64_t timeout_ns) {
    (void)ring_fd;
    (void)sqes;
    (void)cqes;
    (void)min_complete;
    (void)timeout_ns;
    return -ENOSYS;
}

int32_t wing_uring_enter(int64_t ring_fd, uint32_t to_submit, uint32_t min_complete, uint32_t flags) {
    (void)ring_fd;
    (void)to_submit;
    (void)min_complete;
    (void)flags;
    return -ENOSYS;
}
int32_t wing_uring_register_buffers(int64_t ring_fd, wing_iovecs_ro iovecs) {
    (void)ring_fd;
    (void)iovecs;
    return -ENOSYS;
}
int32_t wing_uring_unregister_buffers(int64_t ring_fd) {
    (void)ring_fd;
    return -ENOSYS;
}
int32_t wing_uring_register_files(int64_t ring_fd, const int32_t *fds, uint32_t count) {
    (void)ring_fd;
    (void)fds;
    (void)count;
    return -ENOSYS;
}
int32_t wing_uring_register_files_sparse(int64_t ring_fd, uint32_t nr_slots) {
    (void)ring_fd;
    (void)nr_slots;
    return -ENOSYS;
}
int32_t wing_uring_register_files_update(int64_t ring_fd, uint32_t offset, wing_i32s_ro fds) {
    (void)ring_fd;
    (void)offset;
    (void)fds;
    return -ENOSYS;
}
int32_t wing_uring_unregister_files(int64_t ring_fd) {
    (void)ring_fd;
    return -ENOSYS;
}
int32_t wing_uring_has_fast_poll(int64_t ring_fd) {
    (void)ring_fd;
    return 0;
}
int32_t wing_uring_register_pbuf_ring(int64_t ring_fd, uint64_t ring_addr, uint32_t ring_entries, uint16_t bgid) {
    (void)ring_fd;
    (void)ring_addr;
    (void)ring_entries;
    (void)bgid;
    return -ENOSYS;
}
int32_t wing_uring_alloc_pbuf_ring(int64_t ring_fd, uint16_t bgid, uint32_t entries, uint32_t buf_size,
                                   uint64_t *out_handle) {
    (void)ring_fd;
    (void)bgid;
    (void)entries;
    (void)buf_size;
    if (out_handle) *out_handle = 0;
    return -ENOSYS;
}
void wing_uring_free_pbuf_ring(uint64_t handle) { (void)handle; }
int32_t wing_uring_read_pbuf(uint64_t handle, uint16_t bid, int32_t len, wing_uring_bytes_rw dst) {
    (void)handle;
    (void)bid;
    (void)len;
    (void)dst;
    return -ENOSYS;
}
uint64_t wing_uring_pbuf_addr(uint64_t handle, uint16_t bid) {
    (void)handle;
    (void)bid;
    return 0;
}
void wing_uring_recycle_pbuf(uint64_t handle, uint16_t bid) {
    (void)handle;
    (void)bid;
}
void wing_uring_recycle_pbuf_batch(uint64_t handle, wing_u16s_ro bids) {
    (void)handle;
    (void)bids;
}
void wing_uring_close(int64_t ring_fd) { (void)ring_fd; }

#endif
