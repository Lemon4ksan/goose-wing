// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Lean single-worker Linux epoll and io_uring reactor shim for wing_h1.
// Zero liburing dependency (direct __NR_io_uring_* syscalls), zero hot-path locks,
// lazy demand-paged buffers for < 2.3 MB idle RSS (1w) and < 2.6 MB idle RSS (4w).

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <stdint.h>

#pragma pack(push, 1)
typedef struct {
    const uint8_t *data;
    int64_t len;
} h1_bytes_ro;

typedef struct {
    uint8_t *data;
    int64_t len;
} h1_bytes_rw;

typedef struct {
    int32_t *data;
    int64_t len;
} h1_i32_rw;
#pragma pack(pop)

_Static_assert(sizeof(h1_bytes_ro) == sizeof(void *) + sizeof(int64_t), "h1_bytes_ro ABI mismatch");
_Static_assert(sizeof(h1_bytes_rw) == sizeof(void *) + sizeof(int64_t), "h1_bytes_rw ABI mismatch");
_Static_assert(sizeof(h1_i32_rw) == sizeof(void *) + sizeof(int64_t), "h1_i32_rw ABI mismatch");

#if defined(__linux__)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/io_uring.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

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

#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP (1U << 0)
#endif
#ifndef IORING_FEAT_EXT_ARG
#define IORING_FEAT_EXT_ARG (1U << 8)
#endif

#ifndef IORING_SETUP_CQSIZE
#define IORING_SETUP_CQSIZE (1U << 3)
#endif
#ifndef IORING_SETUP_SUBMIT_ALL
#define IORING_SETUP_SUBMIT_ALL (1U << 7)
#endif
#ifndef IORING_SETUP_COOP_TASKRUN
#define IORING_SETUP_COOP_TASKRUN (1U << 8)
#endif
#ifndef IORING_SETUP_TASKRUN_FLAG
#define IORING_SETUP_TASKRUN_FLAG (1U << 9)
#endif
#ifndef IORING_SETUP_SINGLE_ISSUER
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#endif
#ifndef IORING_SETUP_DEFER_TASKRUN
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)
#endif

#ifndef IORING_ENTER_GETEVENTS
#define IORING_ENTER_GETEVENTS (1U << 0)
#endif
#ifndef IORING_ENTER_EXT_ARG
#define IORING_ENTER_EXT_ARG (1U << 3)
#endif

#ifndef IORING_SQ_CQ_OVERFLOW
#define IORING_SQ_CQ_OVERFLOW (1U << 1)
#endif
#ifndef IORING_SQ_TASKRUN
#define IORING_SQ_TASKRUN (1U << 2)
#endif

#ifndef IOSQE_BUFFER_SELECT
#define IOSQE_BUFFER_SELECT (1U << 5)
#endif

#ifndef IORING_CQE_F_BUFFER
#define IORING_CQE_F_BUFFER (1U << 0)
#endif
#ifndef IORING_CQE_F_MORE
#define IORING_CQE_F_MORE (1U << 1)
#endif
#ifndef IORING_CQE_BUFFER_SHIFT
#define IORING_CQE_BUFFER_SHIFT 16
#endif

#ifndef IORING_OP_ACCEPT
#define IORING_OP_ACCEPT 13
#endif
#ifndef IORING_OP_ASYNC_CANCEL
#define IORING_OP_ASYNC_CANCEL 14
#endif
#ifndef IORING_OP_SEND
#define IORING_OP_SEND 26
#endif
#ifndef IORING_OP_RECV
#define IORING_OP_RECV 27
#endif

#ifndef IORING_ACCEPT_MULTISHOT
#define IORING_ACCEPT_MULTISHOT (1U << 0)
#endif
#ifndef IORING_RECV_MULTISHOT
#define IORING_RECV_MULTISHOT (1U << 1)
#endif

#ifndef IORING_REGISTER_PBUF_RING
#define IORING_REGISTER_PBUF_RING 22
#endif
#ifndef IORING_UNREGISTER_PBUF_RING
#define IORING_UNREGISTER_PBUF_RING 23
#endif

#ifndef _NSIG
#define _NSIG 65
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif
#ifndef MSG_MORE
#define MSG_MORE 0
#endif

#define H1_COMMIT_CLOSE (1 << 0)
#define H1_COMMIT_MORE (1 << 1)

#define H1_BACKEND_AUTO 0
#define H1_BACKEND_EPOLL 1
#define H1_BACKEND_URING 2

#define H1_MAX_LOOPS 256
#define H1_INIT_CONNS 256
#define H1_MAX_CONNS_HARD 1048576
#define H1_READY_CAP 256
#define H1_NO_TX_SLOT 0xFFFFU
#define H1_SMALL_BUF_POOL_MAX 8
#define H1_SMALL_BUF_SIZE 4096U
#define H1_URING_BGID 1
#define H1_TX_POOL_SLOTS 256U
#define H1_TX_SLOT_SIZE 4096U

#define H1_F_IN_USE (1U << 0)
#define H1_F_WANT_OUT (1U << 1)
#define H1_F_RECV_ARMED (1U << 2)
#define H1_F_SEND_ACTIVE (1U << 3)
#define H1_F_CLOSE_AFTER_SEND (1U << 4)
#define H1_F_CLOSING (1U << 5)
#define H1_F_REARM_QUEUED (1U << 6)
#define H1_F_CANCEL_SENT (1U << 7)

#define H1_EF_CANCEL_PENDING (1U << 0)
#define H1_EF_NO_EPOLLIN (1U << 1)
#define H1_EF_EOF_PENDING (1U << 2)

#define H1_OP_ACCEPT 1U
#define H1_OP_RECV 2U
#define H1_OP_SEND 3U
#define H1_OP_CANCEL 4U

#define H1_ACCEPT_UD (((uint64_t)H1_OP_ACCEPT << 24) | 0xFFFFFFULL)

typedef struct {
    int32_t fd;
    uint32_t gen;
    int32_t next_link;
    int32_t lru_prev;
    int64_t last_active_sec;
    uint8_t *rx_buf;
    uint32_t rx_len;
    uint32_t rx_cap;
    uint8_t *tx_buf;
    uint32_t tx_off;
    uint32_t tx_len;
    uint32_t tx_cap;
    uint16_t tx_slot;
    uint8_t flags;
    uint8_t ext_flags;
} h1_conn_t;

_Static_assert(sizeof(h1_conn_t) == 64, "h1_conn_t must remain 64 bytes");

typedef struct {
    uint8_t *ptr;
    uint32_t off;
    uint32_t len;
    uint16_t slot;
    uint8_t is_heap;
    uint8_t _pad;
} h1_uring_send_t;

typedef struct {
    int32_t slot;
    uint32_t gen;
    uint16_t bid;
    uint16_t has_buf;
    int32_t len;
} h1_ready_rx_t;

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t bid;
    uint16_t resv;
} h1_pbuf_desc;

typedef struct {
    union {
        struct {
            uint64_t resv1;
            uint32_t resv2;
            uint16_t resv3;
            uint16_t tail;
        };
        h1_pbuf_desc bufs[1];
    };
} h1_pbuf_ring_hdr;

struct h1_uring_buf_reg {
    uint64_t ring_addr;
    uint32_t ring_entries;
    uint16_t bgid;
    uint16_t flags;
    uint64_t resv[3];
};

struct h1_kernel_timespec {
    int64_t tv_sec;
    long long tv_nsec;
};

struct h1_uring_getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz;
    uint32_t min_wait_usec;
    uint64_t ts;
};

_Static_assert(sizeof(struct h1_uring_getevents_arg) == 24, "getevents_arg must be 24B");

typedef struct {
    uint64_t handle;
    int32_t backend;
    int32_t lis_fd;
    int32_t epfd;
    int32_t max_conns;
    int32_t conn_cap;
    int32_t free_head;
    int32_t active_head;
    int32_t active_tail;
    int32_t active_count;
    int32_t tcp_nodelay;
    int32_t stopping;
    int32_t drain_started;
    int32_t inline_send_mode;
    int64_t idle_timeout_sec;
    int64_t drain_timeout_ms;
    int64_t drain_deadline_ms;
    int64_t max_rx_bytes;
    int64_t now_sec;
    int64_t now_mono_sec;
    int64_t last_rt_sec;
    int64_t last_sweep_sec;

    h1_conn_t *conns;
    h1_uring_send_t *usends;

    uint8_t *small_pool[H1_SMALL_BUF_POOL_MAX];
    int32_t small_pool_top;

    // io_uring state
    int32_t ring_fd;
    int32_t single_mmap;
    uint32_t setup_flags;
    uint32_t features;
    uint32_t sq_entries;
    uint32_t cq_entries;
    void *sq_ring_ptr;
    void *cq_ring_ptr;
    struct io_uring_sqe *sqes_ptr;
    size_t sq_ring_sz;
    size_t cq_ring_sz;
    size_t sqes_sz;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_ring_mask;
    uint32_t *sq_flags;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_ring_mask;
    struct io_uring_cqe *cqes;
    uint32_t sq_pending_tail;

    // pbuf ring state
    uint32_t pbuf_entries;
    uint32_t pbuf_size;
    h1_pbuf_ring_hdr *pbuf_hdr;
    size_t pbuf_ring_sz;
    uint8_t *pbuf_slab;
    size_t pbuf_slab_sz;
    uint16_t pbuf_pending_tail;
    uint8_t pbuf_dirty;
    uint8_t pbuf_registered;
    int32_t pbuf_given;
    int32_t recvs_queued;
    uint8_t enobufs_seen;

    // multishot capability flags
    uint8_t accept_multishot;
    uint8_t accept_armed;
    uint8_t recv_multishot;
    uint8_t accept_cancel_sent;

    // LIFO TX slot pool for zero-malloc in-flight IORING_OP_SEND
    uint8_t *tx_pool_mem;
    size_t tx_pool_sz;
    uint16_t tx_free[H1_TX_POOL_SLOTS];
    int32_t tx_free_top;

    // FIFO ready RX queue & recv rearm queue
    h1_ready_rx_t ready_rx[H1_READY_CAP];
    int32_t ready_count;
    int32_t ready_cur;
    int32_t *rearm_q;
    int32_t rearm_head;
    int32_t rearm_tail;
    int32_t rearm_cap;
    uint32_t cancel_pending_count;

    // epoll event scratch
    struct epoll_event ep_events[H1_READY_CAP];
    int32_t ep_ready_slots[H1_READY_CAP];
    int32_t ep_ready_count;
} h1_loop_t;

static volatile sig_atomic_t g_h1_stop = 0;
static pthread_once_t g_h1_sig_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_h1_table_lock = PTHREAD_MUTEX_INITIALIZER;
static h1_loop_t *g_h1_loops[H1_MAX_LOOPS];
static uint32_t g_h1_next_gen = 1;

static __thread uint64_t tls_h1_handle = 0;
static __thread h1_loop_t *tls_h1_loop = NULL;

static void h1_on_stop_signal(int sig) {
    (void)sig;
    g_h1_stop = 1;
}

static void h1_install_signals_once(void) {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sa_ign.sa_flags = SA_RESTART;
    (void)sigaction(SIGPIPE, &sa_ign, NULL);

    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = h1_on_stop_signal;
    sigemptyset(&sa_stop.sa_mask);
    sa_stop.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa_stop, NULL);
    (void)sigaction(SIGINT, &sa_stop, NULL);
}

static inline uint64_t h1_pack_ud(uint32_t gen, uint32_t op, int32_t slot) {
    return ((uint64_t)gen << 32) | ((uint64_t)(op & 0xFFU) << 24) | ((uint64_t)slot & 0xFFFFFFULL);
}

static inline uint32_t h1_ud_gen(uint64_t ud) { return (uint32_t)(ud >> 32); }
static inline uint32_t h1_ud_op(uint64_t ud) { return (uint32_t)((ud >> 24) & 0xFFU); }
static inline int32_t h1_ud_slot(uint64_t ud) { return (int32_t)(ud & 0xFFFFFFULL); }

static inline int64_t h1_now_ms_mono(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_COARSE, &ts) != 0) {
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static inline void h1_update_clock(h1_loop_t *lp) {
    struct timespec mn;
    if (clock_gettime(CLOCK_MONOTONIC_COARSE, &mn) == 0 || clock_gettime(CLOCK_MONOTONIC, &mn) == 0) {
        lp->now_mono_sec = (int64_t)mn.tv_sec;
    }
    if (lp->now_mono_sec != lp->last_rt_sec) {
        struct timespec rt;
        if (clock_gettime(CLOCK_REALTIME_COARSE, &rt) == 0 || clock_gettime(CLOCK_REALTIME, &rt) == 0) {
            lp->now_sec = (int64_t)rt.tv_sec;
            lp->last_rt_sec = lp->now_mono_sec;
        }
    }
}

static int h1_avoid_fd_zero(int fd) {
    if (fd != 0) return fd;
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return dup_fd >= 0 ? dup_fd : -1;
}

static h1_loop_t *h1_lookup_loop(uint64_t handle) {
    if (handle == 0) return NULL;
    if (__builtin_expect(tls_h1_handle == handle && tls_h1_loop != NULL, 1)) {
        return tls_h1_loop;
    }
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_LOOPS) return NULL;
    pthread_mutex_lock(&g_h1_table_lock);
    h1_loop_t *lp = g_h1_loops[idx - 1];
    if (lp == NULL || lp->handle != handle) {
        lp = NULL;
    }
    pthread_mutex_unlock(&g_h1_table_lock);
    if (lp != NULL) {
        tls_h1_handle = handle;
        tls_h1_loop = lp;
    }
    return lp;
}

static uint8_t *h1_alloc_small_buf(h1_loop_t *lp, uint32_t cap) {
    if (cap <= H1_SMALL_BUF_SIZE && lp->small_pool_top > 0) {
        return lp->small_pool[--lp->small_pool_top];
    }
    return (uint8_t *)malloc((size_t)cap);
}

static void h1_free_small_buf(h1_loop_t *lp, uint8_t *buf, uint32_t cap) {
    if (!buf) return;
    if (cap == H1_SMALL_BUF_SIZE && lp->small_pool_top < H1_SMALL_BUF_POOL_MAX) {
        lp->small_pool[lp->small_pool_top++] = buf;
        return;
    }
    free(buf);
}

static int h1_reserve_buf(h1_loop_t *lp, uint8_t **buf, uint32_t *cap, uint32_t need) {
    if (*cap >= need && *buf != NULL) return 0;
    uint32_t new_cap = *cap > 0 ? *cap : H1_SMALL_BUF_SIZE;
    while (new_cap < need) {
        if (new_cap > (UINT32_MAX / 2U)) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    uint8_t *nb = h1_alloc_small_buf(lp, new_cap);
    if (!nb) return -1;
    if (*buf && *cap > 0) {
        memcpy(nb, *buf, (size_t)*cap);
        h1_free_small_buf(lp, *buf, *cap);
    }
    *buf = nb;
    *cap = new_cap;
    return 0;
}

static void h1_release_conn_rx(h1_loop_t *lp, h1_conn_t *c) {
    if (c->rx_buf) {
        h1_free_small_buf(lp, c->rx_buf, c->rx_cap);
        c->rx_buf = NULL;
        c->rx_cap = 0;
    }
    c->rx_len = 0;
}

static void h1_release_conn_tx(h1_loop_t *lp, h1_conn_t *c) {
    if (c->tx_buf) {
        h1_free_small_buf(lp, c->tx_buf, c->tx_cap);
        c->tx_buf = NULL;
        c->tx_cap = 0;
    }
    c->tx_off = 0;
    c->tx_len = 0;
}

static void h1_lru_remove(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if (c->lru_prev >= 0) {
        lp->conns[c->lru_prev].next_link = c->next_link;
    } else if (lp->active_head == slot) {
        lp->active_head = c->next_link;
    }
    if (c->next_link >= 0) {
        lp->conns[c->next_link].lru_prev = c->lru_prev;
    } else if (lp->active_tail == slot) {
        lp->active_tail = c->lru_prev;
    }
    c->lru_prev = -1;
    c->next_link = -1;
}

static void h1_lru_push_tail(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    c->lru_prev = lp->active_tail;
    c->next_link = -1;
    if (lp->active_tail >= 0) {
        lp->conns[lp->active_tail].next_link = slot;
    } else {
        lp->active_head = slot;
    }
    lp->active_tail = slot;
}

static void h1_lru_touch(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if (c->last_active_sec == lp->now_mono_sec) return;
    c->last_active_sec = lp->now_mono_sec;
    if (lp->active_tail == slot) return;
    h1_lru_remove(lp, slot);
    h1_lru_push_tail(lp, slot);
}

static int h1_grow_conns(h1_loop_t *lp, int32_t new_cap) {
    if (new_cap > lp->max_conns) new_cap = lp->max_conns;
    if (new_cap <= lp->conn_cap) return -1;
    h1_conn_t *nc = (h1_conn_t *)realloc(lp->conns, (size_t)new_cap * sizeof(h1_conn_t));
    if (!nc) return -1;
    lp->conns = nc;
    if (lp->backend == H1_BACKEND_URING) {
        h1_uring_send_t *ns = (h1_uring_send_t *)realloc(lp->usends, (size_t)new_cap * sizeof(h1_uring_send_t));
        if (!ns) {
            return -1;
        }
        memset(ns + lp->conn_cap, 0, (size_t)(new_cap - lp->conn_cap) * sizeof(h1_uring_send_t));
        lp->usends = ns;
    }
    for (int32_t i = lp->conn_cap; i < new_cap; i++) {
        memset(&lp->conns[i], 0, sizeof(h1_conn_t));
        lp->conns[i].fd = -1;
        lp->conns[i].tx_slot = H1_NO_TX_SLOT;
        lp->conns[i].lru_prev = -1;
        lp->conns[i].next_link = (i + 1 < new_cap) ? (i + 1) : lp->free_head;
    }
    lp->free_head = lp->conn_cap;
    lp->conn_cap = new_cap;
    return 0;
}

static int32_t h1_alloc_conn(h1_loop_t *lp, int fd) {
    if (lp->free_head < 0) {
        if (lp->conn_cap >= lp->max_conns) return -1;
        int32_t target = lp->conn_cap < (INT32_MAX / 2) ? (lp->conn_cap * 2) : lp->max_conns;
        if (h1_grow_conns(lp, target) != 0 || lp->free_head < 0) return -1;
    }
    int32_t slot = lp->free_head;
    h1_conn_t *c = &lp->conns[slot];
    lp->free_head = c->next_link;
    uint32_t gen = c->gen + 1U;
    if (gen == 0U) gen = 1U;
    c->fd = fd;
    c->gen = gen;
    c->rx_len = 0;
    c->tx_off = 0;
    c->tx_len = 0;
    c->tx_slot = H1_NO_TX_SLOT;
    c->flags = H1_F_IN_USE;
    c->last_active_sec = lp->now_mono_sec;
    c->lru_prev = -1;
    c->next_link = -1;
    h1_lru_push_tail(lp, slot);
    lp->active_count++;
    return slot;
}

static void h1_free_conn_slot(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    h1_lru_remove(lp, slot);
    h1_release_conn_rx(lp, c);
    h1_release_conn_tx(lp, c);
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->flags = 0;
    c->ext_flags = 0;
    c->gen = (c->gen + 1U) ? (c->gen + 1U) : 1U;
    c->tx_slot = H1_NO_TX_SLOT;
    c->next_link = lp->free_head;
    lp->free_head = slot;
    if (lp->active_count > 0) lp->active_count--;
}

// ---- Listener & Thread Helpers ----------------------------------------------

int32_t wing_h1_loop_install_signals(void) {
    (void)pthread_once(&g_h1_sig_once, h1_install_signals_once);
    return 0;
}

void wing_h1_loop_request_stop(void) { g_h1_stop = 1; }
void wing_h1_loop_reset_stop(void) { g_h1_stop = 0; }
int32_t wing_h1_loop_stop_requested(void) { return g_h1_stop ? 1 : 0; }

int32_t wing_h1_loop_pin_cpu(int32_t cpu_id) {
    if (cpu_id < 0) return 0;
    if (cpu_id >= CPU_SETSIZE) return -EINVAL;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET((int)cpu_id, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : -errno;
}

static int h1_slice_to_cstr(h1_bytes_ro s, char *out, size_t max_out) {
    if (max_out == 0) return -1;
    out[0] = '\0';
    if (s.len < 0 || (uint64_t)s.len >= (uint64_t)max_out) return -1;
    if (s.len == 0) return 0;
    if (!s.data || memchr(s.data, '\0', (size_t)s.len) != NULL) return -1;
    memcpy(out, s.data, (size_t)s.len);
    out[s.len] = '\0';
    return 0;
}

int64_t wing_h1_loop_bind_listener(h1_bytes_ro host, uint16_t port, int32_t backlog, int32_t reuse_port) {
    (void)pthread_once(&g_h1_sig_once, h1_install_signals_once);
    if (backlog <= 0) backlog = 4096;
    char host_buf[256];
    if (h1_slice_to_cstr(host, host_buf, sizeof(host_buf)) != 0) return -EINVAL;
    size_t hlen = strlen(host_buf);
    if (hlen >= 2 && host_buf[0] == '[' && host_buf[hlen - 1] == ']') {
        memmove(host_buf, host_buf + 1, hlen - 2);
        host_buf[hlen - 2] = '\0';
    }

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    int family = AF_INET;
    memset(&ss, 0, sizeof(ss));
    if (host_buf[0] == '\0' || strcmp(host_buf, "0.0.0.0") == 0) {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_ANY);
        a->sin_port = htons(port);
        slen = sizeof(*a);
    } else if (strcmp(host_buf, "::") == 0) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
        a6->sin6_family = AF_INET6;
        a6->sin6_addr = in6addr_any;
        a6->sin6_port = htons(port);
        family = AF_INET6;
        slen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
        if (inet_pton(AF_INET, host_buf, &a4->sin_addr) == 1) {
            a4->sin_family = AF_INET;
            a4->sin_port = htons(port);
            slen = sizeof(*a4);
        } else if (inet_pton(AF_INET6, host_buf, &a6->sin6_addr) == 1) {
            a6->sin6_family = AF_INET6;
            a6->sin6_port = htons(port);
            family = AF_INET6;
            slen = sizeof(*a6);
        } else {
            struct addrinfo hints;
            struct addrinfo *res = NULL;
            memset(&hints, 0, sizeof(hints));
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_family = AF_UNSPEC;
            if (getaddrinfo(host_buf, NULL, &hints, &res) != 0 || !res) return -EINVAL;
            if (res->ai_addrlen > sizeof(ss)) {
                freeaddrinfo(res);
                return -EINVAL;
            }
            family = res->ai_family;
            slen = (socklen_t)res->ai_addrlen;
            memcpy(&ss, res->ai_addr, slen);
            freeaddrinfo(res);
            if (family == AF_INET) {
                ((struct sockaddr_in *)&ss)->sin_port = htons(port);
            } else if (family == AF_INET6) {
                ((struct sockaddr_in6 *)&ss)->sin6_port = htons(port);
            } else {
                return -EAFNOSUPPORT;
            }
        }
    }

    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    fd = h1_avoid_fd_zero(fd);
    if (fd < 0) return -EMFILE;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuse_port) {
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }
#else
    (void)reuse_port;
#endif
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (family == AF_INET6) {
        int zero = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    }
    if (bind(fd, (const struct sockaddr *)&ss, slen) != 0) {
        int err = errno ? errno : EADDRINUSE;
        close(fd);
        return -err;
    }
    if (listen(fd, (int)backlog) != 0) {
        int err = errno ? errno : EINVAL;
        close(fd);
        return -err;
    }
    return (int64_t)fd;
}

uint16_t wing_h1_loop_listener_port(int64_t lis_fd) {
    if (lis_fd <= 0) return 0;
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getsockname((int)lis_fd, (struct sockaddr *)&ss, &slen) != 0) return 0;
    if (ss.ss_family == AF_INET) return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
    if (ss.ss_family == AF_INET6) return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
    return 0;
}

void wing_h1_loop_close_listener(int64_t lis_fd) {
    if (lis_fd > 0) close((int)lis_fd);
}

int32_t wing_h1_loop_backend_available(int32_t backend) {
    if (backend == H1_BACKEND_EPOLL || backend == H1_BACKEND_AUTO) return 1;
    if (backend == H1_BACKEND_URING) {
        struct io_uring_params p;
        memset(&p, 0, sizeof(p));
        long fd = syscall(__NR_io_uring_setup, 8, &p);
        if (fd < 0) return 0;
        close((int)fd);
        return 1;
    }
    return 0;
}

// ---- epoll Backend ----------------------------------------------------------

static void h1_epoll_close_conn(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    if (c->fd >= 0) {
        (void)epoll_ctl(lp->epfd, EPOLL_CTL_DEL, c->fd, NULL);
    }
    h1_free_conn_slot(lp, slot);
}

static void h1_epoll_set_want_out(h1_loop_t *lp, int32_t slot, int want_out) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0 || c->fd < 0) return;
    int want_no_in = (c->flags & H1_F_CLOSE_AFTER_SEND) != 0;
    int cur_out = (c->flags & H1_F_WANT_OUT) != 0;
    int cur_no_in = (c->ext_flags & H1_EF_NO_EPOLLIN) != 0;
    if (cur_out == want_out && cur_no_in == want_no_in) return;
    struct epoll_event ev;
    ev.events = (want_no_in ? 0U : EPOLLIN) | EPOLLRDHUP | (want_out ? EPOLLOUT : 0U);
    ev.data.u64 = (uint64_t)(uint32_t)slot;
    if (epoll_ctl(lp->epfd, EPOLL_CTL_MOD, c->fd, &ev) == 0) {
        if (want_out) {
            c->flags |= H1_F_WANT_OUT;
        } else {
            c->flags &= (uint8_t)~H1_F_WANT_OUT;
        }
        if (want_no_in) {
            c->ext_flags |= H1_EF_NO_EPOLLIN;
        } else {
            c->ext_flags &= (uint8_t)~H1_EF_NO_EPOLLIN;
        }
    }
}

static void h1_epoll_on_peer_eof(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    if (c->tx_len > c->tx_off) {
        c->flags |= H1_F_CLOSE_AFTER_SEND;
        h1_epoll_set_want_out(lp, slot, 1);
        return;
    }
    h1_epoll_close_conn(lp, slot);
}

static void h1_epoll_drain_accepts(h1_loop_t *lp) {
    for (;;) {
        int cfd = accept4(lp->lis_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int32_t slot = h1_alloc_conn(lp, cfd);
        if (slot < 0) {
            close(cfd);
            break;
        }
        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = (uint64_t)(uint32_t)slot;
        if (epoll_ctl(lp->epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            h1_free_conn_slot(lp, slot);
        }
    }
}

static int h1_epoll_flush_tx(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    while (c->tx_off < c->tx_len) {
        size_t rem = (size_t)(c->tx_len - c->tx_off);
        ssize_t n = send(c->fd, c->tx_buf + c->tx_off, rem, MSG_NOSIGNAL);
        if (n > 0) {
            c->tx_off += (uint32_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            h1_epoll_set_want_out(lp, slot, 1);
            return 0;
        }
        h1_epoll_close_conn(lp, slot);
        return -1;
    }
    h1_release_conn_tx(lp, c);
    h1_epoll_set_want_out(lp, slot, 0);
    if (c->flags & H1_F_CLOSE_AFTER_SEND) {
        h1_epoll_close_conn(lp, slot);
        return 1;
    }
    return 0;
}

static int32_t h1_epoll_init(h1_loop_t *lp) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -errno;
    lp->epfd = ep;
    int one = 1;
    if (lp->tcp_nodelay) {
        (void)setsockopt(lp->lis_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = 0xFFFFFFFFULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, lp->lis_fd, &ev) != 0) {
        int err = errno ? errno : EINVAL;
        close(ep);
        lp->epfd = -1;
        return -err;
    }
    return 0;
}

// ---- io_uring Backend -------------------------------------------------------

static int32_t h1_uring_enter_raw(h1_loop_t *lp, uint32_t to_submit, uint32_t min_complete, uint32_t flags,
                                  const void *arg, size_t arg_sz) {
    long rc;
    do {
        rc = syscall(__NR_io_uring_enter, lp->ring_fd, to_submit, min_complete, flags, arg, arg_sz);
    } while (rc < 0 && errno == EINTR && min_complete == 0 && to_submit > 0);
    return rc < 0 ? -errno : (int32_t)rc;
}

static void h1_uring_flush_pbuf_tail(h1_loop_t *lp) {
    if (!lp->pbuf_dirty || !lp->pbuf_hdr) return;
    __atomic_store_n(&lp->pbuf_hdr->tail, lp->pbuf_pending_tail, __ATOMIC_RELEASE);
    lp->pbuf_dirty = 0;
}

static void h1_uring_recycle_bid(h1_loop_t *lp, uint16_t bid) {
    if (!lp->pbuf_hdr || bid >= lp->pbuf_entries) return;
    uint16_t tail = lp->pbuf_pending_tail;
    uint32_t idx = (uint32_t)tail & (lp->pbuf_entries - 1U);
    lp->pbuf_hdr->bufs[idx].addr = (uint64_t)(uintptr_t)(lp->pbuf_slab + (size_t)bid * lp->pbuf_size);
    lp->pbuf_hdr->bufs[idx].len = lp->pbuf_size;
    lp->pbuf_hdr->bufs[idx].bid = bid;
    // Do not write bufs[idx].resv: bufs[0].resv aliases pbuf_hdr->tail.
    lp->pbuf_pending_tail = (uint16_t)(tail + 1U);
    lp->pbuf_dirty = 1;
    lp->pbuf_given++;
}

static void h1_uring_flush_sq(h1_loop_t *lp, uint32_t min_complete, int64_t timeout_ms) {
    h1_uring_flush_pbuf_tail(lp);
    __atomic_store_n(lp->sq_tail, lp->sq_pending_tail, __ATOMIC_RELEASE);
    uint32_t head = __atomic_load_n(lp->sq_head, __ATOMIC_RELAXED);
    uint32_t to_submit = lp->sq_pending_tail - head;
    int need_taskrun =
        (__atomic_load_n(lp->sq_flags, __ATOMIC_RELAXED) & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0;
    if (to_submit == 0 && min_complete == 0 && !need_taskrun) return;

    lp->pbuf_given = 0;
    lp->recvs_queued = 0;
    uint32_t flags = IORING_ENTER_GETEVENTS;
    if (min_complete > 0 && timeout_ms >= 0 && (lp->features & IORING_FEAT_EXT_ARG)) {
        struct h1_kernel_timespec ts;
        ts.tv_sec = timeout_ms / 1000LL;
        ts.tv_nsec = (timeout_ms % 1000LL) * 1000000LL;
        struct h1_uring_getevents_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.sigmask_sz = 0;
        arg.ts = (uint64_t)(uintptr_t)&ts;
        (void)h1_uring_enter_raw(lp, to_submit, min_complete, flags | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
        return;
    }
    (void)h1_uring_enter_raw(lp, to_submit, min_complete, flags, NULL, 0);
}

static struct io_uring_sqe *h1_uring_get_sqe(h1_loop_t *lp) {
    uint32_t head = __atomic_load_n(lp->sq_head, __ATOMIC_RELAXED);
    if ((lp->sq_pending_tail - head) >= lp->sq_entries) {
        h1_uring_flush_sq(lp, 0, -1);
        head = __atomic_load_n(lp->sq_head, __ATOMIC_RELAXED);
        if ((lp->sq_pending_tail - head) >= lp->sq_entries) return NULL;
    }
    uint32_t mask = *lp->sq_ring_mask;
    uint32_t idx = lp->sq_pending_tail & mask;
    struct io_uring_sqe *sqe = &lp->sqes_ptr[idx];
    memset(sqe, 0, sizeof(*sqe));
    lp->sq_array[idx] = idx;
    lp->sq_pending_tail++;
    return sqe;
}

static void h1_uring_rearm_enqueue(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if (c->flags & (H1_F_CLOSING | H1_F_CLOSE_AFTER_SEND | H1_F_REARM_QUEUED)) return;
    int32_t next = (lp->rearm_tail + 1) & (lp->rearm_cap - 1);
    if (next == lp->rearm_head) return;
    lp->rearm_q[lp->rearm_tail] = slot;
    lp->rearm_tail = next;
    c->flags |= H1_F_REARM_QUEUED;
}

static void h1_uring_arm_accept(h1_loop_t *lp) {
    if (lp->stopping || lp->accept_armed || lp->lis_fd < 0) return;
    struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
    if (!sqe) return;
    sqe->opcode = IORING_OP_ACCEPT;
    sqe->fd = lp->lis_fd;
    sqe->accept_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    sqe->ioprio = lp->accept_multishot ? (uint16_t)IORING_ACCEPT_MULTISHOT : 0U;
    sqe->user_data = H1_ACCEPT_UD;
    lp->accept_armed = 1;
}

static int h1_uring_arm_recv(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0 || c->fd < 0) return 0;
    if (c->flags & (H1_F_RECV_ARMED | H1_F_CLOSING | H1_F_CLOSE_AFTER_SEND)) return 0;
    struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
    if (!sqe) {
        h1_uring_rearm_enqueue(lp, slot);
        return -1;
    }
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = c->fd;
    sqe->flags = IOSQE_BUFFER_SELECT;
    sqe->buf_group = H1_URING_BGID;
    sqe->ioprio = lp->recv_multishot ? (uint16_t)IORING_RECV_MULTISHOT : 0U;
    sqe->len = lp->recv_multishot ? 0U : lp->pbuf_size;
    sqe->user_data = h1_pack_ud(c->gen, H1_OP_RECV, slot);
    c->flags |= H1_F_RECV_ARMED;
    lp->recvs_queued++;
    return 0;
}

static int32_t h1_uring_recv_spare(const h1_loop_t *lp) {
    uint32_t cq_ready = __atomic_load_n(lp->cq_tail, __ATOMIC_ACQUIRE) - *lp->cq_head;
    int32_t rest = (int32_t)lp->pbuf_entries - (int32_t)cq_ready;
    return lp->pbuf_given > rest ? lp->pbuf_given : rest;
}

static void h1_uring_drain_rearms(h1_loop_t *lp) {
    if (__builtin_expect(lp->rearm_head == lp->rearm_tail, 1)) return;
    int32_t todo = (lp->rearm_tail - lp->rearm_head) & (lp->rearm_cap - 1);
    while (todo-- > 0 && lp->rearm_head != lp->rearm_tail) {
        if (lp->recvs_queued >= h1_uring_recv_spare(lp)) {
            break;
        }
        int32_t slot = lp->rearm_q[lp->rearm_head];
        lp->rearm_head = (lp->rearm_head + 1) & (lp->rearm_cap - 1);
        h1_conn_t *c = &lp->conns[slot];
        if ((c->flags & H1_F_REARM_QUEUED) == 0) continue;
        c->flags &= (uint8_t)~H1_F_REARM_QUEUED;
        if ((c->flags & H1_F_IN_USE) != 0 && h1_uring_arm_recv(lp, slot) != 0) {
            break;
        }
    }
}

static int h1_uring_ensure_tx_pool(h1_loop_t *lp) {
    if (lp->tx_pool_mem != NULL) return 0;
    lp->tx_pool_sz = (size_t)H1_TX_POOL_SLOTS * (size_t)H1_TX_SLOT_SIZE;
    void *tmem = mmap(NULL, lp->tx_pool_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmem == MAP_FAILED) {
        lp->tx_pool_sz = 0;
        return -1;
    }
    lp->tx_pool_mem = (uint8_t *)tmem;
    lp->tx_free_top = (int32_t)H1_TX_POOL_SLOTS;
    for (uint32_t i = 0; i < H1_TX_POOL_SLOTS; i++) {
        lp->tx_free[i] = (uint16_t)(H1_TX_POOL_SLOTS - 1U - i);
    }
    return 0;
}

static uint16_t h1_tx_slot_alloc(h1_loop_t *lp) {
    if (lp->tx_pool_mem == NULL && h1_uring_ensure_tx_pool(lp) != 0) return H1_NO_TX_SLOT;
    if (lp->tx_free_top <= 0) return H1_NO_TX_SLOT;
    return lp->tx_free[--lp->tx_free_top];
}

static void h1_tx_slot_free(h1_loop_t *lp, uint16_t slot) {
    if (slot == H1_NO_TX_SLOT || slot >= H1_TX_POOL_SLOTS) return;
    if (lp->tx_free_top < (int32_t)H1_TX_POOL_SLOTS) {
        lp->tx_free[lp->tx_free_top++] = slot;
    }
}

static void h1_uring_release_inflight_send(h1_loop_t *lp, h1_uring_send_t *s) {
    if (s->is_heap && s->ptr) {
        free(s->ptr);
    } else if (s->slot != H1_NO_TX_SLOT) {
        h1_tx_slot_free(lp, s->slot);
    }
    memset(s, 0, sizeof(*s));
    s->slot = H1_NO_TX_SLOT;
}

static void h1_uring_try_close(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    c->flags |= H1_F_CLOSING;
    if ((c->flags & H1_F_RECV_ARMED) != 0 && (c->flags & H1_F_CANCEL_SENT) == 0) {
        struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
        if (sqe) {
            sqe->opcode = IORING_OP_ASYNC_CANCEL;
            sqe->addr = h1_pack_ud(c->gen, H1_OP_RECV, slot);
            sqe->user_data = h1_pack_ud(c->gen, H1_OP_CANCEL, slot);
            c->flags |= H1_F_CANCEL_SENT;
            if (c->ext_flags & H1_EF_CANCEL_PENDING) {
                c->ext_flags &= (uint8_t)~H1_EF_CANCEL_PENDING;
                if (lp->cancel_pending_count > 0) lp->cancel_pending_count--;
            }
        } else if ((c->ext_flags & H1_EF_CANCEL_PENDING) == 0) {
            c->ext_flags |= H1_EF_CANCEL_PENDING;
            lp->cancel_pending_count++;
        }
        return;
    }
    if ((c->flags & (H1_F_RECV_ARMED | H1_F_SEND_ACTIVE)) == 0) {
        if (c->ext_flags & H1_EF_CANCEL_PENDING) {
            c->ext_flags &= (uint8_t)~H1_EF_CANCEL_PENDING;
            if (lp->cancel_pending_count > 0) lp->cancel_pending_count--;
        }
        h1_free_conn_slot(lp, slot);
    }
}

static void h1_uring_retry_cancels(h1_loop_t *lp) {
    if (lp->cancel_pending_count == 0) return;
    for (int32_t i = 0; i < lp->conn_cap && lp->cancel_pending_count > 0; i++) {
        h1_conn_t *c = &lp->conns[i];
        if ((c->flags & H1_F_IN_USE) == 0 || (c->ext_flags & H1_EF_CANCEL_PENDING) == 0) continue;
        h1_uring_try_close(lp, i);
        if (c->ext_flags & H1_EF_CANCEL_PENDING) break;
    }
}

static int h1_uring_queue_send_raw(h1_loop_t *lp, int32_t slot, uint8_t *ptr, uint32_t len, uint16_t tx_slot,
                                   uint8_t is_heap) {
    h1_conn_t *c = &lp->conns[slot];
    struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
    if (!sqe) return -1;
    h1_uring_send_t *s = &lp->usends[slot];
    s->ptr = ptr;
    s->off = 0;
    s->len = len;
    s->slot = tx_slot;
    s->is_heap = is_heap;
    sqe->opcode = IORING_OP_SEND;
    sqe->fd = c->fd;
    sqe->addr = (uint64_t)(uintptr_t)ptr;
    sqe->len = len;
    sqe->msg_flags = MSG_NOSIGNAL;
    sqe->user_data = h1_pack_ud(c->gen, H1_OP_SEND, slot);
    c->flags |= H1_F_SEND_ACTIVE;
    return 0;
}

static int h1_uring_start_tx_data(h1_loop_t *lp, int32_t slot, const uint8_t *data, uint32_t len) {
    if (len <= H1_TX_SLOT_SIZE) {
        uint16_t ts = h1_tx_slot_alloc(lp);
        if (ts != H1_NO_TX_SLOT) {
            uint8_t *dst = lp->tx_pool_mem + (size_t)ts * H1_TX_SLOT_SIZE;
            memcpy(dst, data, (size_t)len);
            if (h1_uring_queue_send_raw(lp, slot, dst, len, ts, 0) == 0) return 0;
            h1_tx_slot_free(lp, ts);
            return -1;
        }
    }
    uint8_t *heap = (uint8_t *)malloc((size_t)len);
    if (!heap) return -1;
    memcpy(heap, data, (size_t)len);
    if (h1_uring_queue_send_raw(lp, slot, heap, len, H1_NO_TX_SLOT, 1) == 0) return 0;
    free(heap);
    return -1;
}

static void h1_uring_resubmit_send(h1_loop_t *lp, int32_t slot) {
    h1_conn_t *c = &lp->conns[slot];
    h1_uring_send_t *s = &lp->usends[slot];
    struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
    if (!sqe) {
        h1_uring_release_inflight_send(lp, s);
        c->flags &= (uint8_t)~H1_F_SEND_ACTIVE;
        h1_uring_try_close(lp, slot);
        return;
    }
    sqe->opcode = IORING_OP_SEND;
    sqe->fd = c->fd;
    sqe->addr = (uint64_t)(uintptr_t)(s->ptr + s->off);
    sqe->len = s->len - s->off;
    sqe->msg_flags = MSG_NOSIGNAL;
    sqe->user_data = h1_pack_ud(c->gen, H1_OP_SEND, slot);
}

static void h1_uring_on_send_cqe(h1_loop_t *lp, int32_t slot, int32_t res) {
    h1_conn_t *c = &lp->conns[slot];
    h1_uring_send_t *s = &lp->usends[slot];
    if (res <= 0) {
        if (res == -EAGAIN || res == -EINTR) {
            h1_uring_resubmit_send(lp, slot);
            return;
        }
        h1_uring_release_inflight_send(lp, s);
        c->flags &= (uint8_t)~H1_F_SEND_ACTIVE;
        h1_uring_try_close(lp, slot);
        return;
    }
    if ((uint32_t)res < s->len - s->off) {
        s->off += (uint32_t)res;
        h1_uring_resubmit_send(lp, slot);
        return;
    }
    h1_uring_release_inflight_send(lp, s);
    c->flags &= (uint8_t)~H1_F_SEND_ACTIVE;
    if (c->tx_len > c->tx_off) {
        uint8_t *buf = c->tx_buf;
        uint32_t rem = c->tx_len - c->tx_off;
        if (c->tx_off == 0) {
            c->tx_buf = NULL;
            c->tx_cap = 0;
            c->tx_len = 0;
            if (h1_uring_queue_send_raw(lp, slot, buf, rem, H1_NO_TX_SLOT, 1) != 0) {
                free(buf);
                h1_uring_try_close(lp, slot);
            }
            return;
        }
        if (h1_uring_start_tx_data(lp, slot, buf + c->tx_off, rem) != 0) {
            h1_uring_try_close(lp, slot);
            return;
        }
        h1_release_conn_tx(lp, c);
        return;
    }
    if (c->flags & (H1_F_CLOSING | H1_F_CLOSE_AFTER_SEND)) {
        h1_uring_try_close(lp, slot);
    }
}

static void h1_uring_on_accept_cqe(h1_loop_t *lp, int32_t res, uint32_t flags) {
    if ((flags & IORING_CQE_F_MORE) == 0) {
        lp->accept_armed = 0;
    }
    if (res == -EINVAL && lp->accept_multishot) {
        lp->accept_multishot = 0;
        h1_uring_arm_accept(lp);
        return;
    }
    if (res >= 0) {
        int cfd = res;
        if (lp->stopping) {
            close(cfd);
        } else {
            int32_t slot = h1_alloc_conn(lp, cfd);
            if (slot < 0) {
                close(cfd);
            } else {
                h1_uring_arm_recv(lp, slot);
            }
        }
    }
    if (!lp->stopping && !lp->accept_armed) {
        h1_uring_arm_accept(lp);
    }
}

static int h1_uring_has_queued_rx(const h1_loop_t *lp, int32_t start_idx, int32_t slot, uint32_t gen) {
    for (int32_t i = start_idx; i < lp->ready_count; i++) {
        if (lp->ready_rx[i].slot == slot && lp->ready_rx[i].gen == gen) return 1;
    }
    return 0;
}

static void h1_uring_on_recv_cqe(h1_loop_t *lp, int32_t slot, int32_t res, uint32_t flags) {
    h1_conn_t *c = &lp->conns[slot];
    int has_buf = (flags & IORING_CQE_F_BUFFER) != 0;
    uint16_t bid = has_buf ? (uint16_t)(flags >> IORING_CQE_BUFFER_SHIFT) : 0U;
    if ((flags & IORING_CQE_F_MORE) == 0) {
        c->flags &= (uint8_t)~H1_F_RECV_ARMED;
    }
    if (res == -EINVAL && lp->recv_multishot) {
        if (has_buf) h1_uring_recycle_bid(lp, bid);
        lp->recv_multishot = 0;
        h1_uring_arm_recv(lp, slot);
        return;
    }
    if (res == -ENOBUFS) {
        if (has_buf) h1_uring_recycle_bid(lp, bid);
        lp->enobufs_seen = 1;
        h1_uring_rearm_enqueue(lp, slot);
        return;
    }
    if (res <= 0 || (c->flags & (H1_F_CLOSING | H1_F_CLOSE_AFTER_SEND))) {
        if (has_buf) h1_uring_recycle_bid(lp, bid);
        if (res == 0 && (c->flags & H1_F_CLOSING) == 0 && h1_uring_has_queued_rx(lp, 0, slot, c->gen)) {
            c->ext_flags |= H1_EF_EOF_PENDING;
            return;
        }
        if (res <= 0 || (c->flags & H1_F_CLOSING)) {
            h1_uring_try_close(lp, slot);
        }
        return;
    }
    h1_lru_touch(lp, slot);
    h1_ready_rx_t *ev = &lp->ready_rx[lp->ready_count++];
    ev->slot = slot;
    ev->gen = c->gen;
    ev->bid = bid;
    ev->has_buf = (uint16_t)(has_buf ? 1 : 0);
    ev->len = res;
    if ((c->flags & H1_F_RECV_ARMED) == 0) {
        h1_uring_arm_recv(lp, slot);
    }
}

static void h1_uring_drain_cqes(h1_loop_t *lp, int32_t max_ev) {
    uint32_t head = *lp->cq_head;
    uint32_t tail = __atomic_load_n(lp->cq_tail, __ATOMIC_ACQUIRE);
    uint32_t mask = *lp->cq_ring_mask;

    while (head != tail && lp->ready_count < max_ev) {
        struct io_uring_cqe *cqe = &lp->cqes[head & mask];
        uint64_t ud = cqe->user_data;
        int32_t res = cqe->res;
        uint32_t flags = cqe->flags;
        head++;

        if (ud == H1_ACCEPT_UD) {
            h1_uring_on_accept_cqe(lp, res, flags);
            continue;
        }
        uint32_t op = h1_ud_op(ud);
        uint32_t gen = h1_ud_gen(ud);
        int32_t slot = h1_ud_slot(ud);
        if (slot < 0 || slot >= lp->conn_cap) {
            if (op == H1_OP_RECV && (flags & IORING_CQE_F_BUFFER)) {
                h1_uring_recycle_bid(lp, (uint16_t)(flags >> IORING_CQE_BUFFER_SHIFT));
            }
            continue;
        }
        h1_conn_t *c = &lp->conns[slot];
        if ((c->flags & H1_F_IN_USE) == 0 || c->gen != gen) {
            if (op == H1_OP_RECV && (flags & IORING_CQE_F_BUFFER)) {
                h1_uring_recycle_bid(lp, (uint16_t)(flags >> IORING_CQE_BUFFER_SHIFT));
            }
            continue;
        }
        if (op == H1_OP_RECV) {
            h1_uring_on_recv_cqe(lp, slot, res, flags);
        } else if (op == H1_OP_SEND) {
            h1_uring_on_send_cqe(lp, slot, res);
        } else if (op == H1_OP_CANCEL) {
            c->flags &= (uint8_t)~H1_F_CANCEL_SENT;
            if ((c->flags & (H1_F_RECV_ARMED | H1_F_SEND_ACTIVE)) == 0) {
                h1_free_conn_slot(lp, slot);
            }
        }
    }
    __atomic_store_n(lp->cq_head, head, __ATOMIC_RELEASE);
}

static uint32_t h1_round_pow2(uint32_t v) {
    uint32_t p = 1U;
    while (p < v && p < (1U << 20))
        p <<= 1U;
    return p;
}

static int32_t h1_uring_init(h1_loop_t *lp, uint32_t ring_entries, uint32_t pbuf_entries, uint32_t pbuf_size) {
    if (ring_entries < 32U) ring_entries = 512U;
    if (ring_entries > 32768U) ring_entries = 32768U;
    ring_entries = h1_round_pow2(ring_entries);
    if (pbuf_entries < 16U) pbuf_entries = 64U;
    if (pbuf_entries > 32768U) pbuf_entries = 32768U;
    pbuf_entries = h1_round_pow2(pbuf_entries);
    if (pbuf_size < 512U) pbuf_size = 4096U;
    if (pbuf_size > 65536U) pbuf_size = 65536U;

    const uint32_t flag_candidates[4] = {
        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_SUBMIT_ALL |
            IORING_SETUP_CQSIZE,
        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_SUBMIT_ALL,
        IORING_SETUP_COOP_TASKRUN,
        0U,
    };
    struct io_uring_params params;
    long fd = -1;
    int last_err = ENOSYS;
    for (int i = 0; i < 4; i++) {
        memset(&params, 0, sizeof(params));
        params.flags = flag_candidates[i];
        if (params.flags & IORING_SETUP_CQSIZE) {
            params.cq_entries = ring_entries * 4U;
        }
        fd = syscall(__NR_io_uring_setup, ring_entries, &params);
        if (fd >= 0) break;
        last_err = errno ? errno : EINVAL;
        if (last_err != EINVAL) return -last_err;
    }
    if (fd < 0) return -last_err;

    lp->ring_fd = (int32_t)fd;
    lp->setup_flags = params.flags;
    lp->features = params.features;
    lp->sq_entries = params.sq_entries;
    lp->cq_entries = params.cq_entries;

    size_t sring_sz = params.sq_off.array + (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cring_sz = params.cq_off.cqes + (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
        lp->single_mmap = 1;
    }
    lp->sq_ring_sz = sring_sz;
    lp->cq_ring_sz = cring_sz;
    lp->sqes_sz = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);

    lp->sq_ring_ptr = mmap(NULL, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, lp->ring_fd, IORING_OFF_SQ_RING);
    if (lp->sq_ring_ptr == MAP_FAILED) {
        lp->sq_ring_ptr = NULL;
        return -ENOMEM;
    }
    if (lp->single_mmap) {
        lp->cq_ring_ptr = lp->sq_ring_ptr;
    } else {
        lp->cq_ring_ptr = mmap(NULL, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, lp->ring_fd, IORING_OFF_CQ_RING);
        if (lp->cq_ring_ptr == MAP_FAILED) {
            lp->cq_ring_ptr = NULL;
            return -ENOMEM;
        }
    }
    lp->sqes_ptr = (struct io_uring_sqe *)mmap(NULL, lp->sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED, lp->ring_fd,
                                               IORING_OFF_SQES);
    if (lp->sqes_ptr == MAP_FAILED) {
        lp->sqes_ptr = NULL;
        return -ENOMEM;
    }

    uint8_t *sq_base = (uint8_t *)lp->sq_ring_ptr;
    uint8_t *cq_base = (uint8_t *)lp->cq_ring_ptr;
    lp->sq_head = (uint32_t *)(sq_base + params.sq_off.head);
    lp->sq_tail = (uint32_t *)(sq_base + params.sq_off.tail);
    lp->sq_ring_mask = (uint32_t *)(sq_base + params.sq_off.ring_mask);
    lp->sq_flags = (uint32_t *)(sq_base + params.sq_off.flags);
    lp->sq_array = (uint32_t *)(sq_base + params.sq_off.array);
    lp->cq_head = (uint32_t *)(cq_base + params.cq_off.head);
    lp->cq_tail = (uint32_t *)(cq_base + params.cq_off.tail);
    lp->cq_ring_mask = (uint32_t *)(cq_base + params.cq_off.ring_mask);
    lp->cqes = (struct io_uring_cqe *)(cq_base + params.cq_off.cqes);
    lp->sq_pending_tail = *lp->sq_tail;

    // Demand-paged PBUF_RING (no MAP_POPULATE, no slab memset -> minimal idle RSS).
    lp->pbuf_entries = pbuf_entries;
    lp->pbuf_size = pbuf_size;
    lp->pbuf_ring_sz = (size_t)pbuf_entries * sizeof(h1_pbuf_desc);
    if (lp->pbuf_ring_sz < 4096U) lp->pbuf_ring_sz = 4096U;
    lp->pbuf_slab_sz = (size_t)pbuf_entries * (size_t)pbuf_size;

    void *rmem = mmap(NULL, lp->pbuf_ring_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *smem = mmap(NULL, lp->pbuf_slab_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rmem == MAP_FAILED || smem == MAP_FAILED) {
        if (rmem != MAP_FAILED) munmap(rmem, lp->pbuf_ring_sz);
        if (smem != MAP_FAILED) munmap(smem, lp->pbuf_slab_sz);
        return -ENOMEM;
    }
    lp->pbuf_hdr = (h1_pbuf_ring_hdr *)rmem;
    lp->pbuf_slab = (uint8_t *)smem;
    for (uint32_t i = 0; i < pbuf_entries; i++) {
        lp->pbuf_hdr->bufs[i].addr = (uint64_t)(uintptr_t)(lp->pbuf_slab + (size_t)i * pbuf_size);
        lp->pbuf_hdr->bufs[i].len = pbuf_size;
        lp->pbuf_hdr->bufs[i].bid = (uint16_t)i;
    }
    lp->pbuf_pending_tail = (uint16_t)pbuf_entries;
    __atomic_store_n(&lp->pbuf_hdr->tail, lp->pbuf_pending_tail, __ATOMIC_RELEASE);

    struct h1_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = (uint64_t)(uintptr_t)lp->pbuf_hdr;
    reg.ring_entries = pbuf_entries;
    reg.bgid = H1_URING_BGID;
    if (syscall(__NR_io_uring_register, lp->ring_fd, IORING_REGISTER_PBUF_RING, &reg, 1) < 0) {
        return -errno;
    }
    lp->pbuf_registered = 1;

    lp->rearm_cap = (int32_t)h1_round_pow2((uint32_t)lp->max_conns + 16U);
    if (lp->rearm_cap > 65536) lp->rearm_cap = 65536;
    lp->rearm_q = (int32_t *)malloc((size_t)lp->rearm_cap * sizeof(int32_t));
    if (!lp->rearm_q) return -ENOMEM;

    lp->accept_multishot = 1;
    lp->recv_multishot = 1;
    int one = 1;
    if (lp->tcp_nodelay) {
        (void)setsockopt(lp->lis_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    // Default to inline send(2) fast path; cuts peak RSS (no TX pool faulted) and boosts 1w/1x.
    // Opt into batched IORING_OP_SEND via H1_URING_BATCH_SEND=1 or H1_URING_INLINE_SEND=0.
    lp->inline_send_mode = 1;
    const char *env_batch = getenv("H1_URING_BATCH_SEND");
    const char *env_inline = getenv("H1_URING_INLINE_SEND");
    if ((env_batch && env_batch[0] == '1') || (env_inline && env_inline[0] == '0')) {
        lp->inline_send_mode = 0;
        if (h1_uring_ensure_tx_pool(lp) != 0) return -ENOMEM;
    }
    h1_uring_arm_accept(lp);
    return 0;
}

// ---- Lifecycle, Idle Sweep & Unified Poll/Commit API ------------------------

static void h1_close_conn_any(h1_loop_t *lp, int32_t slot) {
    if (lp->backend == H1_BACKEND_EPOLL) {
        h1_epoll_close_conn(lp, slot);
    } else {
        h1_uring_try_close(lp, slot);
    }
}

static void h1_sweep_idle(h1_loop_t *lp) {
    if (lp->idle_timeout_sec <= 0) return;
    if (lp->now_mono_sec == lp->last_sweep_sec) return;
    lp->last_sweep_sec = lp->now_mono_sec;
    int32_t slot = lp->active_head;
    while (slot >= 0) {
        h1_conn_t *c = &lp->conns[slot];
        int32_t next = c->next_link;
        if (lp->now_mono_sec - c->last_active_sec < lp->idle_timeout_sec) {
            break;
        }
        h1_close_conn_any(lp, slot);
        slot = next;
    }
}

static void h1_begin_drain(h1_loop_t *lp) {
    if (lp->drain_started) return;
    lp->drain_started = 1;
    lp->stopping = 1;
    lp->drain_deadline_ms = h1_now_ms_mono() + lp->drain_timeout_ms;
    if (lp->backend == H1_BACKEND_EPOLL && lp->epfd >= 0 && lp->lis_fd >= 0) {
        (void)epoll_ctl(lp->epfd, EPOLL_CTL_DEL, lp->lis_fd, NULL);
    } else if (lp->backend == H1_BACKEND_URING && lp->accept_armed && !lp->accept_cancel_sent) {
        struct io_uring_sqe *sqe = h1_uring_get_sqe(lp);
        if (sqe) {
            sqe->opcode = IORING_OP_ASYNC_CANCEL;
            sqe->addr = H1_ACCEPT_UD;
            sqe->user_data = 0;
            lp->accept_cancel_sent = 1;
        }
    }
    int32_t slot = lp->active_head;
    while (slot >= 0) {
        h1_conn_t *c = &lp->conns[slot];
        int32_t next = c->next_link;
        int has_pending = (c->tx_len > c->tx_off) || ((c->flags & H1_F_SEND_ACTIVE) != 0);
        if (!has_pending) {
            h1_close_conn_any(lp, slot);
        } else {
            c->flags |= H1_F_CLOSE_AFTER_SEND;
        }
        slot = next;
    }
}

static void h1_destroy_inner(h1_loop_t *lp) {
    if (lp->ring_fd >= 0) {
        if (lp->pbuf_registered) {
            struct h1_uring_buf_reg reg;
            memset(&reg, 0, sizeof(reg));
            reg.bgid = H1_URING_BGID;
            (void)syscall(__NR_io_uring_register, lp->ring_fd, IORING_UNREGISTER_PBUF_RING, &reg, 1);
        }
        close(lp->ring_fd);
        lp->ring_fd = -1;
    }
    if (lp->conns) {
        for (int32_t i = 0; i < lp->conn_cap; i++) {
            h1_conn_t *c = &lp->conns[i];
            if (c->rx_buf) free(c->rx_buf);
            if (c->tx_buf) free(c->tx_buf);
            if (c->fd >= 0) close(c->fd);
        }
        free(lp->conns);
    }
    if (lp->usends) {
        for (int32_t i = 0; i < lp->conn_cap; i++) {
            if (lp->usends[i].is_heap && lp->usends[i].ptr) free(lp->usends[i].ptr);
        }
        free(lp->usends);
    }
    for (int32_t i = 0; i < lp->small_pool_top; i++) {
        free(lp->small_pool[i]);
    }
    if (lp->epfd >= 0) close(lp->epfd);
    if (lp->sqes_ptr) munmap(lp->sqes_ptr, lp->sqes_sz);
    if (!lp->single_mmap && lp->cq_ring_ptr) munmap(lp->cq_ring_ptr, lp->cq_ring_sz);
    if (lp->sq_ring_ptr) munmap(lp->sq_ring_ptr, lp->sq_ring_sz);
    if (lp->pbuf_slab) munmap(lp->pbuf_slab, lp->pbuf_slab_sz);
    if (lp->pbuf_hdr) munmap(lp->pbuf_hdr, lp->pbuf_ring_sz);
    if (lp->tx_pool_mem) munmap(lp->tx_pool_mem, lp->tx_pool_sz);
    if (lp->rearm_q) free(lp->rearm_q);
    free(lp);
}

uint64_t wing_h1_loop_create(int64_t lis_fd, int32_t backend, int32_t max_conns, uint32_t idle_timeout_ms,
                             uint32_t drain_timeout_ms, int64_t max_rx_bytes, uint32_t ring_entries,
                             uint32_t pbuf_entries, uint32_t pbuf_size, int32_t tcp_nodelay, int32_t *out_backend) {
    (void)pthread_once(&g_h1_sig_once, h1_install_signals_once);
    if (out_backend) *out_backend = 0;
    if (lis_fd <= 0) return 0;
    if (backend != H1_BACKEND_AUTO && backend != H1_BACKEND_EPOLL && backend != H1_BACKEND_URING) return 0;
    if (max_conns < 1) max_conns = 4096;
    if (max_conns > H1_MAX_CONNS_HARD) max_conns = H1_MAX_CONNS_HARD;
    if (max_rx_bytes < 4096) max_rx_bytes = 10493952;
    if (max_rx_bytes > 0x3FFFFFFF) max_rx_bytes = 0x3FFFFFFF;

    h1_loop_t *lp = (h1_loop_t *)calloc(1, sizeof(h1_loop_t));
    if (!lp) return 0;
    lp->lis_fd = (int32_t)lis_fd;
    lp->epfd = -1;
    lp->ring_fd = -1;
    lp->max_conns = max_conns;
    lp->free_head = -1;
    lp->active_head = -1;
    lp->active_tail = -1;
    lp->tcp_nodelay = tcp_nodelay ? 1 : 0;
    lp->idle_timeout_sec = (int64_t)(((uint64_t)idle_timeout_ms + 999ULL) / 1000ULL);
    lp->drain_timeout_ms = (int64_t)drain_timeout_ms;
    lp->max_rx_bytes = max_rx_bytes;
    lp->last_rt_sec = -1;
    h1_update_clock(lp);
    lp->last_sweep_sec = lp->now_mono_sec;

    int init_cap = max_conns < H1_INIT_CONNS ? max_conns : H1_INIT_CONNS;
    int try_uring = (backend == H1_BACKEND_AUTO || backend == H1_BACKEND_URING);
    if (try_uring) {
        lp->backend = H1_BACKEND_URING;
        if (h1_grow_conns(lp, init_cap) == 0 && h1_uring_init(lp, ring_entries, pbuf_entries, pbuf_size) == 0) {
            goto register_loop;
        }
        if (backend == H1_BACKEND_URING) {
            h1_destroy_inner(lp);
            return 0;
        }
        // Fallback to epoll cleanly on kernels/seccomp blocking io_uring.
        h1_destroy_inner(lp);
        lp = (h1_loop_t *)calloc(1, sizeof(h1_loop_t));
        if (!lp) return 0;
        lp->lis_fd = (int32_t)lis_fd;
        lp->epfd = -1;
        lp->ring_fd = -1;
        lp->max_conns = max_conns;
        lp->free_head = -1;
        lp->active_head = -1;
        lp->active_tail = -1;
        lp->tcp_nodelay = tcp_nodelay ? 1 : 0;
        lp->idle_timeout_sec = (int64_t)(((uint64_t)idle_timeout_ms + 999ULL) / 1000ULL);
        lp->drain_timeout_ms = (int64_t)drain_timeout_ms;
        lp->max_rx_bytes = max_rx_bytes;
        lp->last_rt_sec = -1;
        h1_update_clock(lp);
        lp->last_sweep_sec = lp->now_mono_sec;
    }

    lp->backend = H1_BACKEND_EPOLL;
    if (h1_grow_conns(lp, init_cap) != 0 || h1_epoll_init(lp) != 0) {
        h1_destroy_inner(lp);
        return 0;
    }

register_loop:
    pthread_mutex_lock(&g_h1_table_lock);
    uint64_t handle = 0;
    for (int i = 0; i < H1_MAX_LOOPS; i++) {
        if (g_h1_loops[i] == NULL) {
            uint32_t gen = g_h1_next_gen++;
            if (gen == 0U) gen = g_h1_next_gen++;
            handle = ((uint64_t)gen << 16) | (uint64_t)(i + 1);
            lp->handle = handle;
            g_h1_loops[i] = lp;
            break;
        }
    }
    pthread_mutex_unlock(&g_h1_table_lock);
    if (handle == 0) {
        h1_destroy_inner(lp);
        return 0;
    }
    tls_h1_handle = handle;
    tls_h1_loop = lp;
    if (out_backend) *out_backend = lp->backend;
    return handle;
}

void wing_h1_loop_destroy(uint64_t handle) {
    if (handle == 0) return;
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_LOOPS) return;
    h1_loop_t *lp = NULL;
    pthread_mutex_lock(&g_h1_table_lock);
    if (g_h1_loops[idx - 1] != NULL && g_h1_loops[idx - 1]->handle == handle) {
        lp = g_h1_loops[idx - 1];
        g_h1_loops[idx - 1] = NULL;
    }
    pthread_mutex_unlock(&g_h1_table_lock);
    if (!lp) return;
    if (tls_h1_handle == handle) {
        tls_h1_handle = 0;
        tls_h1_loop = NULL;
    }
    h1_destroy_inner(lp);
}

int32_t wing_h1_loop_poll(uint64_t handle, h1_i32_rw out_slots, int32_t timeout_ms, int64_t *out_now_sec) {
    h1_loop_t *lp = h1_lookup_loop(handle);
    if (!lp || !out_slots.data || out_slots.len <= 0) return -1;
    if (g_h1_stop && !lp->drain_started) {
        h1_begin_drain(lp);
    }
    if (lp->drain_started && (lp->active_count == 0 || h1_now_ms_mono() >= lp->drain_deadline_ms)) {
        return -2;
    }
    int32_t max_ev = out_slots.len < H1_READY_CAP ? (int32_t)out_slots.len : H1_READY_CAP;

    if (lp->backend == H1_BACKEND_EPOLL) {
        int n = epoll_wait(lp->epfd, lp->ep_events, max_ev, timeout_ms);
        h1_update_clock(lp);
        if (out_now_sec) *out_now_sec = lp->now_sec;
        if (n < 0) {
            if (errno == EINTR) return 0;
            return -1;
        }
        int32_t out_n = 0;
        for (int i = 0; i < n; i++) {
            uint32_t evf = lp->ep_events[i].events;
            uint64_t ud = lp->ep_events[i].data.u64;
            if (ud == 0xFFFFFFFFULL) {
                if (!lp->stopping) h1_epoll_drain_accepts(lp);
                continue;
            }
            int32_t slot = (int32_t)(uint32_t)ud;
            if (slot < 0 || slot >= lp->conn_cap) continue;
            h1_conn_t *c = &lp->conns[slot];
            if ((c->flags & H1_F_IN_USE) == 0) continue;
            if ((evf & EPOLLOUT) != 0 && c->tx_len > c->tx_off) {
                if (h1_epoll_flush_tx(lp, slot) != 0) continue;
            }
            if (((evf & EPOLLIN) != 0 || ((evf & (EPOLLHUP | EPOLLRDHUP)) != 0 && c->rx_len > 0)) &&
                (c->flags & H1_F_CLOSE_AFTER_SEND) == 0) {
                h1_lru_touch(lp, slot);
                out_slots.data[out_n++] = slot;
                continue;
            }
            if ((evf & (EPOLLERR | EPOLLHUP)) != 0) {
                h1_epoll_close_conn(lp, slot);
            } else if ((evf & EPOLLRDHUP) != 0) {
                h1_epoll_on_peer_eof(lp, slot);
            }
        }
        h1_sweep_idle(lp);
        return out_n;
    }

    // io_uring backend: flush queued SENDs/rearrms/cancels + wait for >= 1 CQE in one syscall.
    // Gate re-arms against spare pbuf count to eliminate -ENOBUFS storms when active_conns > pbuf_entries;
    // drain idle rearm_q in non-blocking passes before blocking so no quiet connection stays unarmed.
    if (__builtin_expect(lp->cancel_pending_count > 0, 0)) {
        h1_uring_retry_cancels(lp);
    }
    lp->ready_count = 0;
    lp->ready_cur = -1;
    lp->enobufs_seen = 0;
    h1_uring_drain_cqes(lp, max_ev);
    if (lp->ready_count == 0) {
        h1_uring_drain_rearms(lp);
        for (int pass = 0; pass < 4 && lp->ready_count == 0 && !lp->enobufs_seen && lp->rearm_head != lp->rearm_tail;
             pass++) {
            h1_uring_flush_sq(lp, 0U, -1);
            h1_uring_drain_cqes(lp, max_ev);
            if (lp->ready_count > 0 || lp->enobufs_seen) break;
            int32_t prev_recvs = lp->recvs_queued;
            h1_uring_drain_rearms(lp);
            if (lp->recvs_queued == prev_recvs) break;
        }
        if (lp->ready_count == 0) {
            h1_uring_flush_sq(lp, 1U, (int64_t)timeout_ms);
            h1_uring_drain_cqes(lp, max_ev);
            if (__builtin_expect(lp->cancel_pending_count > 0, 0)) {
                h1_uring_retry_cancels(lp);
            }
        }
    }
    h1_update_clock(lp);
    if (out_now_sec) *out_now_sec = lp->now_sec;
    int32_t emit = lp->ready_count < max_ev ? lp->ready_count : max_ev;
    for (int32_t i = 0; i < emit; i++) {
        out_slots.data[i] = i;
    }
    h1_sweep_idle(lp);
    return emit;
}

static int32_t h1_append_rx_pending(h1_loop_t *lp, h1_conn_t *c, const uint8_t *src, uint32_t len) {
    if (len == 0) return 0;
    if ((int64_t)c->rx_len + (int64_t)len > lp->max_rx_bytes) return -1;
    uint32_t need = c->rx_len + len;
    if (h1_reserve_buf(lp, &c->rx_buf, &c->rx_cap, need) != 0) return -1;
    memcpy(c->rx_buf + c->rx_len, src, (size_t)len);
    c->rx_len = need;
    return 0;
}

int32_t wing_h1_loop_read_rx(uint64_t handle, int32_t idx_or_slot, h1_bytes_rw dst, int32_t *out_slot) {
    h1_loop_t *lp = h1_lookup_loop(handle);
    if (!lp || !dst.data || dst.len <= 0) return -1;

    if (lp->backend == H1_BACKEND_EPOLL) {
        int32_t slot = idx_or_slot;
        if (out_slot) *out_slot = slot;
        if (slot < 0 || slot >= lp->conn_cap) return 0;
        h1_conn_t *c = &lp->conns[slot];
        if ((c->flags & H1_F_IN_USE) == 0 || c->fd < 0) return 0;
        if ((int64_t)c->rx_len >= dst.len) {
            int64_t room = lp->max_rx_bytes - (int64_t)c->rx_len;
            if (room <= 0) {
                h1_epoll_close_conn(lp, slot);
                return 0;
            }
            uint32_t chunk = (uint32_t)(room > 65536 ? 65536 : room);
            if (h1_reserve_buf(lp, &c->rx_buf, &c->rx_cap, c->rx_len + chunk) != 0) {
                h1_epoll_close_conn(lp, slot);
                return 0;
            }
            ssize_t rn;
            do {
                rn = recv(c->fd, c->rx_buf + c->rx_len, (size_t)chunk, 0);
            } while (rn < 0 && errno == EINTR);
            if (rn == 0) {
                c->flags |= H1_F_CLOSE_AFTER_SEND;
                h1_epoll_set_want_out(lp, slot, c->tx_len > c->tx_off);
                return -(int32_t)c->rx_len;
            }
            if (rn < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                h1_epoll_close_conn(lp, slot);
                return 0;
            }
            if (rn > 0) c->rx_len += (uint32_t)rn;
            return -(int32_t)c->rx_len;
        }
        if (c->rx_len > 0) {
            memcpy(dst.data, c->rx_buf, (size_t)c->rx_len);
        }
        int64_t avail = dst.len - (int64_t)c->rx_len;
        ssize_t n;
        do {
            n = recv(c->fd, dst.data + c->rx_len, (size_t)avail, 0);
        } while (n < 0 && errno == EINTR);
        if (n == 0) {
            if (c->rx_len > 0) {
                int32_t pending = (int32_t)c->rx_len;
                c->rx_len = 0;
                c->flags |= H1_F_CLOSE_AFTER_SEND;
                h1_epoll_set_want_out(lp, slot, c->tx_len > c->tx_off);
                return pending;
            }
            h1_epoll_on_peer_eof(lp, slot);
            return 0;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int32_t pending = (int32_t)c->rx_len;
                c->rx_len = 0;
                return pending;
            }
            h1_epoll_close_conn(lp, slot);
            return 0;
        }
        int32_t total = c->rx_len + (int32_t)n;
        c->rx_len = 0;
        return total;
    }

    // io_uring backend: idx_or_slot indexes lp->ready_rx[].
    if (idx_or_slot < 0 || idx_or_slot >= lp->ready_count) return 0;
    lp->ready_cur = idx_or_slot;
    h1_ready_rx_t ev = lp->ready_rx[idx_or_slot];
    int32_t slot = ev.slot;
    if (out_slot) *out_slot = slot;
    if (slot < 0 || slot >= lp->conn_cap) {
        if (ev.has_buf) h1_uring_recycle_bid(lp, ev.bid);
        return 0;
    }
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0 || c->gen != ev.gen || (c->flags & (H1_F_CLOSING | H1_F_CLOSE_AFTER_SEND))) {
        if (ev.has_buf) h1_uring_recycle_bid(lp, ev.bid);
        return 0;
    }
    const uint8_t *pbuf_ptr = ev.has_buf ? (lp->pbuf_slab + (size_t)ev.bid * lp->pbuf_size) : NULL;
    int64_t total = (int64_t)c->rx_len + (int64_t)ev.len;
    if (total > lp->max_rx_bytes) {
        if (ev.has_buf) h1_uring_recycle_bid(lp, ev.bid);
        h1_uring_try_close(lp, slot);
        return 0;
    }
    if (total > dst.len) {
        // Stash into conn->rx_buf so caller can grow overflow buffer and retry with wing_h1_loop_get_pending_rx.
        if (pbuf_ptr && h1_append_rx_pending(lp, c, pbuf_ptr, (uint32_t)ev.len) != 0) {
            h1_uring_recycle_bid(lp, ev.bid);
            h1_uring_try_close(lp, slot);
            return 0;
        }
        if (ev.has_buf) h1_uring_recycle_bid(lp, ev.bid);
        return -(int32_t)total;
    }
    if (c->rx_len > 0) {
        memcpy(dst.data, c->rx_buf, (size_t)c->rx_len);
    }
    if (pbuf_ptr && ev.len > 0) {
        memcpy(dst.data + c->rx_len, pbuf_ptr, (size_t)ev.len);
    }
    if (ev.has_buf) h1_uring_recycle_bid(lp, ev.bid);
    c->rx_len = 0;
    return (int32_t)total;
}

int32_t wing_h1_loop_get_pending_rx(uint64_t handle, int32_t slot, h1_bytes_rw dst) {
    h1_loop_t *lp = h1_lookup_loop(handle);
    if (!lp || !dst.data || slot < 0 || slot >= lp->conn_cap) return -1;
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0 || c->rx_len == 0) return 0;
    if ((int64_t)c->rx_len > dst.len) return -(int32_t)c->rx_len;
    memcpy(dst.data, c->rx_buf, (size_t)c->rx_len);
    int32_t n = (int32_t)c->rx_len;
    c->rx_len = 0;
    return n;
}

#define H1_MAX_PENDING_TX_BYTES (16U * 1024U * 1024U)

static int h1_append_tx_pending(h1_loop_t *lp, h1_conn_t *c, const uint8_t *src, uint32_t len) {
    if (len == 0) return 0;
    if (c->tx_off > 0 && c->tx_len > c->tx_off) {
        uint32_t rem = c->tx_len - c->tx_off;
        memmove(c->tx_buf, c->tx_buf + c->tx_off, (size_t)rem);
        c->tx_off = 0;
        c->tx_len = rem;
    } else if (c->tx_off >= c->tx_len) {
        c->tx_off = 0;
        c->tx_len = 0;
    }
    if (len > H1_MAX_PENDING_TX_BYTES || c->tx_len > H1_MAX_PENDING_TX_BYTES - len) return -1;
    uint32_t need = c->tx_len + len;
    if (need < c->tx_len) return -1;
    if (h1_reserve_buf(lp, &c->tx_buf, &c->tx_cap, need) != 0) return -1;
    memcpy(c->tx_buf + c->tx_len, src, (size_t)len);
    c->tx_len = need;
    return 0;
}

int32_t wing_h1_loop_commit(uint64_t handle, int32_t slot, h1_bytes_ro rx_tail, h1_bytes_ro tx_data,
                            int32_t commit_flags) {
    h1_loop_t *lp = h1_lookup_loop(handle);
    if (!lp || slot < 0 || slot >= lp->conn_cap || rx_tail.len < 0 || tx_data.len < 0) return -1;
    h1_conn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return 0;
    int should_close = (commit_flags & H1_COMMIT_CLOSE) != 0;
    int send_more = (!should_close && (commit_flags & H1_COMMIT_MORE) != 0);
    if (lp->backend == H1_BACKEND_URING && !send_more && (c->ext_flags & H1_EF_EOF_PENDING) != 0 &&
        !h1_uring_has_queued_rx(lp, lp->ready_cur + 1, slot, c->gen)) {
        should_close = 1;
    }
    if (lp->backend == H1_BACKEND_EPOLL && !send_more && (c->flags & H1_F_CLOSE_AFTER_SEND) != 0) {
        should_close = 1;
    }
    int send_flags = MSG_NOSIGNAL | MSG_DONTWAIT | (send_more ? MSG_MORE : 0);

    if (rx_tail.len < 0 || tx_data.len < 0 || rx_tail.len > lp->max_rx_bytes || tx_data.len > 0x3FFFFFFF) {
        h1_close_conn_any(lp, slot);
        return -1;
    }

    if (!should_close) {
        if (rx_tail.len > 0 && rx_tail.data != NULL) {
            if (c->rx_buf != NULL && rx_tail.data >= c->rx_buf && rx_tail.data < c->rx_buf + c->rx_cap) {
                size_t avail_tail = (size_t)((c->rx_buf + c->rx_cap) - rx_tail.data);
                if ((size_t)rx_tail.len > avail_tail) {
                    h1_close_conn_any(lp, slot);
                    return -1;
                }
                memmove(c->rx_buf, rx_tail.data, (size_t)rx_tail.len);
                c->rx_len = (uint32_t)rx_tail.len;
            } else {
                c->rx_len = 0;
                if (h1_append_rx_pending(lp, c, rx_tail.data, (uint32_t)rx_tail.len) != 0) {
                    h1_close_conn_any(lp, slot);
                    return -1;
                }
            }
        } else {
            h1_release_conn_rx(lp, c);
        }
    } else {
        h1_release_conn_rx(lp, c);
    }

    if (lp->backend == H1_BACKEND_EPOLL) {
        if (tx_data.len > 0 && tx_data.data != NULL) {
            if (c->tx_len > c->tx_off) {
                if (h1_append_tx_pending(lp, c, tx_data.data, (uint32_t)tx_data.len) != 0) {
                    h1_epoll_close_conn(lp, slot);
                    return -1;
                }
                if (should_close) c->flags |= H1_F_CLOSE_AFTER_SEND;
                return h1_epoll_flush_tx(lp, slot);
            }
            int64_t off = 0;
            while (off < tx_data.len) {
                ssize_t n = send(c->fd, tx_data.data + off, (size_t)(tx_data.len - off), send_flags);
                if (n > 0) {
                    off += (int64_t)n;
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    if (h1_append_tx_pending(lp, c, tx_data.data + off, (uint32_t)(tx_data.len - off)) != 0) {
                        h1_epoll_close_conn(lp, slot);
                        return -1;
                    }
                    if (should_close) c->flags |= H1_F_CLOSE_AFTER_SEND;
                    h1_epoll_set_want_out(lp, slot, 1);
                    return 0;
                }
                h1_epoll_close_conn(lp, slot);
                return -1;
            }
        }
        if (should_close) {
            if (c->tx_len > c->tx_off) {
                c->flags |= H1_F_CLOSE_AFTER_SEND;
                h1_epoll_set_want_out(lp, slot, 1);
            } else {
                h1_epoll_close_conn(lp, slot);
            }
        }
        return 0;
    }

    // io_uring backend
    if (tx_data.len > 0 && tx_data.data != NULL) {
        if ((c->flags & H1_F_SEND_ACTIVE) != 0 || c->tx_len > c->tx_off) {
            if (h1_append_tx_pending(lp, c, tx_data.data, (uint32_t)tx_data.len) != 0) {
                h1_uring_try_close(lp, slot);
                return -1;
            }
        } else if (lp->inline_send_mode) {
            int64_t off = 0;
            while (off < tx_data.len) {
                ssize_t n = send(c->fd, tx_data.data + off, (size_t)(tx_data.len - off), send_flags);
                if (n > 0) {
                    off += (int64_t)n;
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    if (h1_uring_start_tx_data(lp, slot, tx_data.data + off, (uint32_t)(tx_data.len - off)) != 0) {
                        h1_uring_try_close(lp, slot);
                        return -1;
                    }
                    break;
                }
                h1_uring_try_close(lp, slot);
                return -1;
            }
        } else {
            if (h1_uring_start_tx_data(lp, slot, tx_data.data, (uint32_t)tx_data.len) != 0) {
                h1_uring_try_close(lp, slot);
                return -1;
            }
        }
    }
    if (should_close) {
        if ((c->flags & H1_F_SEND_ACTIVE) != 0 || c->tx_len > c->tx_off) {
            c->flags |= H1_F_CLOSE_AFTER_SEND;
        } else {
            h1_uring_try_close(lp, slot);
        }
    }
    return 0;
}

#else

// Non-Linux stubs if this file is accidentally compiled on another OS.
int32_t wing_h1_loop_install_signals(void) { return 0; }
void wing_h1_loop_request_stop(void) {}
void wing_h1_loop_reset_stop(void) {}
int32_t wing_h1_loop_stop_requested(void) { return 0; }
int32_t wing_h1_loop_pin_cpu(int32_t cpu_id) {
    (void)cpu_id;
    return 0;
}
int64_t wing_h1_loop_bind_listener(h1_bytes_ro host, uint16_t port, int32_t backlog, int32_t reuse_port) {
    (void)host;
    (void)port;
    (void)backlog;
    (void)reuse_port;
    return -38;
}
uint16_t wing_h1_loop_listener_port(int64_t lis_fd) {
    (void)lis_fd;
    return 0;
}
void wing_h1_loop_close_listener(int64_t lis_fd) { (void)lis_fd; }
int32_t wing_h1_loop_backend_available(int32_t backend) {
    (void)backend;
    return 0;
}
uint64_t wing_h1_loop_create(int64_t lis_fd, int32_t backend, int32_t max_conns, uint32_t idle_timeout_ms,
                             uint32_t drain_timeout_ms, int64_t max_rx_bytes, uint32_t ring_entries,
                             uint32_t pbuf_entries, uint32_t pbuf_size, int32_t tcp_nodelay, int32_t *out_backend) {
    (void)lis_fd;
    (void)backend;
    (void)max_conns;
    (void)idle_timeout_ms;
    (void)drain_timeout_ms;
    (void)max_rx_bytes;
    (void)ring_entries;
    (void)pbuf_entries;
    (void)pbuf_size;
    (void)tcp_nodelay;
    if (out_backend) *out_backend = 0;
    return 0;
}
void wing_h1_loop_destroy(uint64_t handle) { (void)handle; }
int32_t wing_h1_loop_poll(uint64_t handle, h1_i32_rw out_slots, int32_t timeout_ms, int64_t *out_now_sec) {
    (void)handle;
    (void)out_slots;
    (void)timeout_ms;
    if (out_now_sec) *out_now_sec = 0;
    return -1;
}
int32_t wing_h1_loop_read_rx(uint64_t handle, int32_t idx_or_slot, h1_bytes_rw dst, int32_t *out_slot) {
    (void)handle;
    (void)idx_or_slot;
    (void)dst;
    if (out_slot) *out_slot = -1;
    return -1;
}
int32_t wing_h1_loop_get_pending_rx(uint64_t handle, int32_t slot, h1_bytes_rw dst) {
    (void)handle;
    (void)slot;
    (void)dst;
    return -1;
}
int32_t wing_h1_loop_commit(uint64_t handle, int32_t slot, h1_bytes_ro rx_tail, h1_bytes_ro tx_data,
                            int32_t commit_flags) {
    (void)handle;
    (void)slot;
    (void)rx_tail;
    (void)tx_data;
    (void)commit_flags;
    return -1;
}

#endif
