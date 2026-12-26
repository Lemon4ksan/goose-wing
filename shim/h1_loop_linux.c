// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Thin Linux OS syscall glue (epoll + direct __NR_io_uring_* ring) for wing_h1.
// Connection tables, RX/TX buffers, LRU idle sweeps, and graceful drain live in h1/event_loop.goose.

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

typedef struct {
    const int64_t *data;
    int64_t len;
} h1_i64_ro;
#pragma pack(pop)

_Static_assert(sizeof(h1_bytes_ro) == sizeof(void *) + sizeof(int64_t), "h1_bytes_ro ABI mismatch");
_Static_assert(sizeof(h1_bytes_rw) == sizeof(void *) + sizeof(int64_t), "h1_bytes_rw ABI mismatch");
_Static_assert(sizeof(h1_i32_rw) == sizeof(void *) + sizeof(int64_t), "h1_i32_rw ABI mismatch");
_Static_assert(sizeof(h1_i64_ro) == sizeof(void *) + sizeof(int64_t), "h1_i64_ro ABI mismatch");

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
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif
#ifndef MSG_MORE
#define MSG_MORE 0
#endif

#define H1_BACKEND_AUTO 0
#define H1_BACKEND_EPOLL 1
#define H1_BACKEND_URING 2

#define H1_EV_IN (1U << 0)
#define H1_EV_OUT (1U << 1)
#define H1_EV_ERR (1U << 2)
#define H1_EV_HUP (1U << 3)
#define H1_EV_RDHUP (1U << 4)

#define H1_UEV_ACCEPT 1U
#define H1_UEV_RECV 2U
#define H1_UEV_EOF 3U
#define H1_UEV_ERR 4U
#define H1_UEV_SEND_DONE 5U
#define H1_UEV_CLOSED 6U

#define H1_MAX_RINGS 256
#define H1_READY_CAP 256
#define H1_MAX_CONNS_HARD 1048576
#define H1_URING_BGID 1
#define H1_NO_TX_SLOT 0xFFFFU
#define H1_TX_POOL_SLOTS 256U
#define H1_TX_SLOT_SIZE 4096U

#define H1_UF_IN_USE (1U << 0)
#define H1_UF_RECV_ARMED (1U << 1)
#define H1_UF_SEND_ACTIVE (1U << 2)
#define H1_UF_CLOSING (1U << 3)
#define H1_UF_REARM_QUEUED (1U << 4)
#define H1_UF_CANCEL_SENT (1U << 5)
#define H1_UF_CANCEL_PENDING (1U << 6)

#define H1_OP_ACCEPT 1U
#define H1_OP_RECV 2U
#define H1_OP_SEND 3U
#define H1_OP_CANCEL 4U
#define H1_ACCEPT_UD (((uint64_t)H1_OP_ACCEPT << 24) | 0xFFFFFFULL)

typedef struct {
    int32_t fd;
    uint32_t gen;
    uint8_t flags;
    uint8_t tx_is_heap;
    uint16_t tx_slot;
    uint32_t tx_off;
    uint32_t tx_len;
    uint8_t *tx_ptr;
} h1_uslot_t;

typedef struct {
    uint16_t bid;
    uint16_t has_buf;
    int32_t len;
} h1_ready_pbuf_t;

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
    int32_t lis_fd;
    int32_t ring_fd;
    int32_t single_mmap;
    int32_t max_conns;
    int32_t slot_cap;
    int32_t stopping;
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

    uint8_t accept_multishot;
    uint8_t accept_armed;
    uint8_t recv_multishot;
    uint8_t accept_cancel_sent;

    uint8_t *tx_pool_mem;
    size_t tx_pool_sz;
    uint16_t tx_free[H1_TX_POOL_SLOTS];
    int32_t tx_free_top;

    h1_uslot_t *uslots;
    h1_ready_pbuf_t ready_pbuf[H1_READY_CAP];
    int32_t ready_pbuf_n;
    int32_t *rearm_q;
    int32_t rearm_head;
    int32_t rearm_tail;
    int32_t rearm_cap;
    uint32_t cancel_pending_count;
} h1_uring_t;

static volatile sig_atomic_t g_h1_stop = 0;
static pthread_once_t g_h1_sig_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_h1_ring_lock = PTHREAD_MUTEX_INITIALIZER;
static h1_uring_t *g_h1_rings[H1_MAX_RINGS];
static uint32_t g_h1_next_gen = 1;
static __thread uint64_t tls_uhandle = 0;
static __thread h1_uring_t *tls_uring = NULL;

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
    (void)sigaction(SIGTERM, &sa_stop, NULL);
    (void)sigaction(SIGINT, &sa_stop, NULL);
}

static inline uint64_t h1_pack_ud(uint32_t gen, uint32_t op, int32_t slot) {
    return ((uint64_t)gen << 32) | ((uint64_t)(op & 0xFFU) << 24) | ((uint64_t)slot & 0xFFFFFFULL);
}
static inline uint32_t h1_ud_gen(uint64_t ud) { return (uint32_t)(ud >> 32); }
static inline uint32_t h1_ud_op(uint64_t ud) { return (uint32_t)((ud >> 24) & 0xFFU); }
static inline int32_t h1_ud_slot(uint64_t ud) { return (int32_t)(ud & 0xFFFFFFULL); }

static int h1_avoid_fd_zero(int fd) {
    if (fd != 0) return fd;
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return dup_fd >= 0 ? dup_fd : -1;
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

// ---- Signals, Clock, Listener & Socket Syscalls -----------------------------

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

void wing_h1_loop_now(int64_t *out_rt_sec, int64_t *out_mono_ms) {
    struct timespec mn;
    if (out_mono_ms) {
        if (clock_gettime(CLOCK_MONOTONIC_COARSE, &mn) == 0 || clock_gettime(CLOCK_MONOTONIC, &mn) == 0) {
            *out_mono_ms = (int64_t)mn.tv_sec * 1000LL + (int64_t)(mn.tv_nsec / 1000000L);
        } else {
            *out_mono_ms = 0;
        }
    }
    if (out_rt_sec) {
        struct timespec rt;
        if (clock_gettime(CLOCK_REALTIME_COARSE, &rt) == 0 || clock_gettime(CLOCK_REALTIME, &rt) == 0) {
            *out_rt_sec = (int64_t)rt.tv_sec;
        } else {
            *out_rt_sec = (int64_t)time(NULL);
        }
    }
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
    } else if (inet_pton(AF_INET, host_buf, &((struct sockaddr_in *)&ss)->sin_addr) == 1) {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
        a4->sin_family = AF_INET;
        a4->sin_port = htons(port);
        slen = sizeof(*a4);
    } else if (inet_pton(AF_INET6, host_buf, &((struct sockaddr_in6 *)&ss)->sin6_addr) == 1) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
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
        if (family == AF_INET)
            ((struct sockaddr_in *)&ss)->sin_port = htons(port);
        else if (family == AF_INET6)
            ((struct sockaddr_in6 *)&ss)->sin6_port = htons(port);
        else
            return -EAFNOSUPPORT;
    }

    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    fd = h1_avoid_fd_zero(fd);
    if (fd < 0) return -EMFILE;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuse_port) (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#else
    (void)reuse_port;
#endif
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (family == AF_INET6) {
        int zero = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    }
    if (bind(fd, (const struct sockaddr *)&ss, slen) != 0 || listen(fd, (int)backlog) != 0) {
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

void wing_h1_loop_close_listener(int64_t fd) {
    if (fd > 0) close((int)fd);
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

int64_t wing_h1_loop_accept_nb(int64_t lis_fd, int32_t tcp_nodelay) {
    if (lis_fd <= 0) return -1;
    int cfd;
    do {
        cfd = accept4((int)lis_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    } while (cfd < 0 && errno == EINTR);
    if (cfd < 0) return -1;
    if (tcp_nodelay) {
        int one = 1;
        (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return (int64_t)cfd;
}

int32_t wing_h1_loop_recv_nb(int64_t fd, h1_bytes_rw dst) {
    if (fd <= 0 || !dst.data || dst.len <= 0) return -1;
    ssize_t n;
    do {
        n = recv((int)fd, dst.data, (size_t)(dst.len > 0x3FFFFFFF ? 0x3FFFFFFF : dst.len), 0);
    } while (n < 0 && errno == EINTR);
    if (n >= 0) return (int32_t)n;
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
}

int32_t wing_h1_loop_send_nb(int64_t fd, h1_bytes_ro src, int32_t send_more) {
    if (fd <= 0 || !src.data || src.len <= 0) return -1;
    int flags = MSG_NOSIGNAL | MSG_DONTWAIT | (send_more ? MSG_MORE : 0);
    ssize_t n;
    do {
        n = send((int)fd, src.data, (size_t)(src.len > 0x3FFFFFFF ? 0x3FFFFFFF : src.len), flags);
    } while (n < 0 && errno == EINTR);
    if (n > 0) return (int32_t)n;
    return (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? -2 : -1;
}

int32_t wing_h1_loop_poll_fds(h1_i64_ro fds, h1_bytes_rw ev_io, int32_t nfds, int32_t timeout_ms) {
    (void)fds;
    (void)ev_io;
    (void)nfds;
    (void)timeout_ms;
    return -1;
}

// ---- Thin Linux epoll Syscall Wrappers --------------------------------------

int64_t wing_h1_loop_ep_create(int64_t lis_fd, int32_t tcp_nodelay) {
    (void)pthread_once(&g_h1_sig_once, h1_install_signals_once);
    if (lis_fd <= 0) return -1;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -1;
    if (tcp_nodelay) {
        int one = 1;
        (void)setsockopt((int)lis_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = 0xFFFFFFFFULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, (int)lis_fd, &ev) != 0) {
        close(ep);
        return -1;
    }
    return (int64_t)ep;
}

int32_t wing_h1_loop_ep_ctl(int64_t epfd, int32_t op, int64_t fd, uint8_t ev_mask, int32_t slot) {
    if (epfd < 0 || fd <= 0) return -1;
    if (op == 3) return epoll_ctl((int)epfd, EPOLL_CTL_DEL, (int)fd, NULL) == 0 ? 0 : -1;
    struct epoll_event ev;
    ev.events = EPOLLRDHUP | ((ev_mask & H1_EV_IN) ? EPOLLIN : 0U) | ((ev_mask & H1_EV_OUT) ? EPOLLOUT : 0U);
    ev.data.u64 = (uint64_t)(uint32_t)slot;
    int ctl_op = (op == 1) ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    return epoll_ctl((int)epfd, ctl_op, (int)fd, &ev) == 0 ? 0 : -1;
}

int32_t wing_h1_loop_ep_wait(int64_t epfd, h1_i32_rw out_slots, h1_bytes_rw out_events, int32_t timeout_ms) {
    if (epfd < 0 || !out_slots.data || !out_events.data || out_slots.len <= 0 || out_events.len <= 0) return -1;
    int max_ev = (int)(out_slots.len < out_events.len ? out_slots.len : out_events.len);
    if (max_ev > H1_READY_CAP) max_ev = H1_READY_CAP;
    struct epoll_event evs[H1_READY_CAP];
    int n = epoll_wait((int)epfd, evs, max_ev, timeout_ms);
    if (n < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < n; i++) {
        uint32_t ef = evs[i].events;
        uint64_t ud = evs[i].data.u64;
        out_slots.data[i] = (ud == 0xFFFFFFFFULL) ? -1 : (int32_t)(uint32_t)ud;
        uint8_t m = 0;
        if (ef & EPOLLIN) m |= H1_EV_IN;
        if (ef & EPOLLOUT) m |= H1_EV_OUT;
        if (ef & EPOLLERR) m |= H1_EV_ERR;
        if (ef & EPOLLHUP) m |= H1_EV_HUP;
        if (ef & EPOLLRDHUP) m |= H1_EV_RDHUP;
        out_events.data[i] = m;
    }
    return n;
}

// ---- Thin Linux io_uring Ring & PBUF_RING Glue ------------------------------

static h1_uring_t *h1_lookup_ring(uint64_t handle) {
    if (handle == 0) return NULL;
    if (__builtin_expect(tls_uhandle == handle && tls_uring != NULL, 1)) return tls_uring;
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_RINGS) return NULL;
    pthread_mutex_lock(&g_h1_ring_lock);
    h1_uring_t *u = g_h1_rings[idx - 1];
    if (u == NULL || u->handle != handle) u = NULL;
    pthread_mutex_unlock(&g_h1_ring_lock);
    if (u != NULL) {
        tls_uhandle = handle;
        tls_uring = u;
    }
    return u;
}

static uint32_t h1_round_pow2(uint32_t v) {
    uint32_t p = 1U;
    while (p < v && p < (1U << 20))
        p <<= 1U;
    return p;
}

static int32_t h1_uring_enter_raw(h1_uring_t *u, uint32_t to_submit, uint32_t min_complete, uint32_t flags,
                                  const void *arg, size_t arg_sz) {
    long rc;
    do {
        rc = syscall(__NR_io_uring_enter, u->ring_fd, to_submit, min_complete, flags, arg, arg_sz);
    } while (rc < 0 && errno == EINTR && min_complete == 0 && to_submit > 0);
    return rc < 0 ? -errno : (int32_t)rc;
}

static void h1_uring_flush_pbuf_tail(h1_uring_t *u) {
    if (!u->pbuf_dirty || !u->pbuf_hdr) return;
    __atomic_store_n(&u->pbuf_hdr->tail, u->pbuf_pending_tail, __ATOMIC_RELEASE);
    u->pbuf_dirty = 0;
}

static void h1_uring_recycle_bid(h1_uring_t *u, uint16_t bid) {
    if (!u->pbuf_hdr || bid >= u->pbuf_entries) return;
    uint16_t tail = u->pbuf_pending_tail;
    uint32_t idx = (uint32_t)tail & (u->pbuf_entries - 1U);
    u->pbuf_hdr->bufs[idx].addr = (uint64_t)(uintptr_t)(u->pbuf_slab + (size_t)bid * u->pbuf_size);
    u->pbuf_hdr->bufs[idx].len = u->pbuf_size;
    u->pbuf_hdr->bufs[idx].bid = bid;
    u->pbuf_pending_tail = (uint16_t)(tail + 1U);
    u->pbuf_dirty = 1;
    u->pbuf_given++;
}

static void h1_uring_flush_sq(h1_uring_t *u, uint32_t min_complete, int64_t timeout_ms) {
    h1_uring_flush_pbuf_tail(u);
    __atomic_store_n(u->sq_tail, u->sq_pending_tail, __ATOMIC_RELEASE);
    uint32_t head = __atomic_load_n(u->sq_head, __ATOMIC_RELAXED);
    uint32_t to_submit = u->sq_pending_tail - head;
    int need_taskrun =
        (__atomic_load_n(u->sq_flags, __ATOMIC_RELAXED) & (IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN)) != 0;
    if (to_submit == 0 && min_complete == 0 && !need_taskrun) return;
    u->pbuf_given = 0;
    u->recvs_queued = 0;
    uint32_t flags = IORING_ENTER_GETEVENTS;
    if (min_complete > 0 && timeout_ms >= 0 && (u->features & IORING_FEAT_EXT_ARG)) {
        struct h1_kernel_timespec ts;
        ts.tv_sec = timeout_ms / 1000LL;
        ts.tv_nsec = (timeout_ms % 1000LL) * 1000000LL;
        struct h1_uring_getevents_arg arg;
        memset(&arg, 0, sizeof(arg));
        arg.ts = (uint64_t)(uintptr_t)&ts;
        (void)h1_uring_enter_raw(u, to_submit, min_complete, flags | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
        return;
    }
    (void)h1_uring_enter_raw(u, to_submit, min_complete, flags, NULL, 0);
}

static struct io_uring_sqe *h1_uring_get_sqe(h1_uring_t *u) {
    uint32_t head = __atomic_load_n(u->sq_head, __ATOMIC_RELAXED);
    if ((u->sq_pending_tail - head) >= u->sq_entries) {
        h1_uring_flush_sq(u, 0, -1);
        head = __atomic_load_n(u->sq_head, __ATOMIC_RELAXED);
        if ((u->sq_pending_tail - head) >= u->sq_entries) return NULL;
    }
    uint32_t idx = u->sq_pending_tail & *u->sq_ring_mask;
    struct io_uring_sqe *sqe = &u->sqes_ptr[idx];
    memset(sqe, 0, sizeof(*sqe));
    u->sq_array[idx] = idx;
    u->sq_pending_tail++;
    return sqe;
}

static void h1_uring_rearm_enqueue(h1_uring_t *u, int32_t slot) {
    h1_uslot_t *s = &u->uslots[slot];
    if (s->flags & (H1_UF_CLOSING | H1_UF_REARM_QUEUED)) return;
    int32_t next = (u->rearm_tail + 1) & (u->rearm_cap - 1);
    if (next == u->rearm_head) return;
    u->rearm_q[u->rearm_tail] = slot;
    u->rearm_tail = next;
    s->flags |= H1_UF_REARM_QUEUED;
}

static void h1_uring_arm_accept(h1_uring_t *u) {
    if (u->stopping || u->accept_armed || u->lis_fd < 0) return;
    struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
    if (!sqe) return;
    sqe->opcode = IORING_OP_ACCEPT;
    sqe->fd = u->lis_fd;
    sqe->accept_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    sqe->ioprio = u->accept_multishot ? (uint16_t)IORING_ACCEPT_MULTISHOT : 0U;
    sqe->user_data = H1_ACCEPT_UD;
    u->accept_armed = 1;
}

static int h1_uring_arm_recv(h1_uring_t *u, int32_t slot) {
    h1_uslot_t *s = &u->uslots[slot];
    if ((s->flags & H1_UF_IN_USE) == 0 || s->fd < 0) return 0;
    if (s->flags & (H1_UF_RECV_ARMED | H1_UF_CLOSING)) return 0;
    struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
    if (!sqe) {
        h1_uring_rearm_enqueue(u, slot);
        return -1;
    }
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = s->fd;
    sqe->flags = IOSQE_BUFFER_SELECT;
    sqe->buf_group = H1_URING_BGID;
    sqe->ioprio = u->recv_multishot ? (uint16_t)IORING_RECV_MULTISHOT : 0U;
    sqe->len = u->recv_multishot ? 0U : u->pbuf_size;
    sqe->user_data = h1_pack_ud(s->gen, H1_OP_RECV, slot);
    s->flags |= H1_UF_RECV_ARMED;
    u->recvs_queued++;
    return 0;
}

static void h1_uring_drain_rearms(h1_uring_t *u) {
    if (__builtin_expect(u->rearm_head == u->rearm_tail, 1)) return;
    uint32_t cq_ready = __atomic_load_n(u->cq_tail, __ATOMIC_ACQUIRE) - *u->cq_head;
    int32_t rest = (int32_t)u->pbuf_entries - (int32_t)cq_ready;
    int32_t spare = u->pbuf_given > rest ? u->pbuf_given : rest;
    int32_t todo = (u->rearm_tail - u->rearm_head) & (u->rearm_cap - 1);
    while (todo-- > 0 && u->rearm_head != u->rearm_tail && u->recvs_queued < spare) {
        int32_t slot = u->rearm_q[u->rearm_head];
        u->rearm_head = (u->rearm_head + 1) & (u->rearm_cap - 1);
        h1_uslot_t *s = &u->uslots[slot];
        if ((s->flags & H1_UF_REARM_QUEUED) == 0) continue;
        s->flags &= (uint8_t)~H1_UF_REARM_QUEUED;
        if ((s->flags & H1_UF_IN_USE) != 0 && h1_uring_arm_recv(u, slot) != 0) break;
    }
}

static int h1_uring_ensure_tx_pool(h1_uring_t *u) {
    if (u->tx_pool_mem != NULL) return 0;
    u->tx_pool_sz = (size_t)H1_TX_POOL_SLOTS * (size_t)H1_TX_SLOT_SIZE;
    void *tmem = mmap(NULL, u->tx_pool_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmem == MAP_FAILED) {
        u->tx_pool_sz = 0;
        return -1;
    }
    u->tx_pool_mem = (uint8_t *)tmem;
    u->tx_free_top = (int32_t)H1_TX_POOL_SLOTS;
    for (uint32_t i = 0; i < H1_TX_POOL_SLOTS; i++)
        u->tx_free[i] = (uint16_t)(H1_TX_POOL_SLOTS - 1U - i);
    return 0;
}

static void h1_uring_release_tx(h1_uring_t *u, h1_uslot_t *s) {
    if (s->tx_is_heap && s->tx_ptr)
        free(s->tx_ptr);
    else if (s->tx_slot != H1_NO_TX_SLOT && s->tx_slot < H1_TX_POOL_SLOTS &&
             u->tx_free_top < (int32_t)H1_TX_POOL_SLOTS) {
        u->tx_free[u->tx_free_top++] = s->tx_slot;
    }
    s->tx_ptr = NULL;
    s->tx_off = 0;
    s->tx_len = 0;
    s->tx_slot = H1_NO_TX_SLOT;
    s->tx_is_heap = 0;
}

static void h1_uring_finish_close(h1_uslot_t *s) {
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->flags = 0;
    s->gen = (s->gen + 1U) ? (s->gen + 1U) : 1U;
}

static int h1_uring_request_close(h1_uring_t *u, int32_t slot) {
    h1_uslot_t *s = &u->uslots[slot];
    if ((s->flags & H1_UF_IN_USE) == 0) return 1;
    s->flags |= H1_UF_CLOSING;
    if ((s->flags & H1_UF_RECV_ARMED) != 0 && (s->flags & H1_UF_CANCEL_SENT) == 0) {
        struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
        if (sqe) {
            sqe->opcode = IORING_OP_ASYNC_CANCEL;
            sqe->addr = h1_pack_ud(s->gen, H1_OP_RECV, slot);
            sqe->user_data = h1_pack_ud(s->gen, H1_OP_CANCEL, slot);
            s->flags |= H1_UF_CANCEL_SENT;
            if (s->flags & H1_UF_CANCEL_PENDING) {
                s->flags &= (uint8_t)~H1_UF_CANCEL_PENDING;
                if (u->cancel_pending_count > 0) u->cancel_pending_count--;
            }
        } else if ((s->flags & H1_UF_CANCEL_PENDING) == 0) {
            s->flags |= H1_UF_CANCEL_PENDING;
            u->cancel_pending_count++;
        }
        return 0;
    }
    if ((s->flags & (H1_UF_RECV_ARMED | H1_UF_SEND_ACTIVE)) == 0) {
        if (s->flags & H1_UF_CANCEL_PENDING) {
            s->flags &= (uint8_t)~H1_UF_CANCEL_PENDING;
            if (u->cancel_pending_count > 0) u->cancel_pending_count--;
        }
        h1_uring_finish_close(s);
        return 1;
    }
    return 0;
}

static void h1_uring_retry_cancels(h1_uring_t *u) {
    if (u->cancel_pending_count == 0) return;
    for (int32_t i = 0; i < u->slot_cap && u->cancel_pending_count > 0; i++) {
        if ((u->uslots[i].flags & H1_UF_CANCEL_PENDING) == 0) continue;
        (void)h1_uring_request_close(u, i);
        if (u->uslots[i].flags & H1_UF_CANCEL_PENDING) break;
    }
}

static void h1_uring_resubmit_send(h1_uring_t *u, int32_t slot, h1_bytes_rw kinds, h1_i32_rw slots, h1_i32_rw aux,
                                   int32_t *out_n) {
    h1_uslot_t *s = &u->uslots[slot];
    struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
    if (!sqe) {
        h1_uring_release_tx(u, s);
        s->flags &= (uint8_t)~H1_UF_SEND_ACTIVE;
        kinds.data[*out_n] = H1_UEV_ERR;
        slots.data[*out_n] = slot;
        aux.data[(*out_n)++] = 0;
        return;
    }
    sqe->opcode = IORING_OP_SEND;
    sqe->fd = s->fd;
    sqe->addr = (uint64_t)(uintptr_t)(s->tx_ptr + s->tx_off);
    sqe->len = s->tx_len - s->tx_off;
    sqe->msg_flags = MSG_NOSIGNAL;
    sqe->user_data = h1_pack_ud(s->gen, H1_OP_SEND, slot);
}

static void h1_uring_drain_cqes(h1_uring_t *u, h1_bytes_rw kinds, h1_i32_rw slots, h1_i32_rw aux, int32_t max_ev,
                                int32_t *out_n) {
    uint32_t head = *u->cq_head;
    uint32_t tail = __atomic_load_n(u->cq_tail, __ATOMIC_ACQUIRE);
    uint32_t mask = *u->cq_ring_mask;

    while (head != tail && *out_n < max_ev && u->ready_pbuf_n < H1_READY_CAP) {
        struct io_uring_cqe *cqe = &u->cqes[head & mask];
        uint64_t ud = cqe->user_data;
        int32_t res = cqe->res;
        uint32_t flags = cqe->flags;
        head++;

        if (ud == H1_ACCEPT_UD) {
            if ((flags & IORING_CQE_F_MORE) == 0) u->accept_armed = 0;
            if (res == -EINVAL && u->accept_multishot) {
                u->accept_multishot = 0;
            } else if (res >= 0) {
                if (u->stopping) {
                    close(res);
                } else {
                    kinds.data[*out_n] = H1_UEV_ACCEPT;
                    slots.data[*out_n] = res;
                    aux.data[(*out_n)++] = 0;
                }
            }
            if (!u->stopping && !u->accept_armed) h1_uring_arm_accept(u);
            continue;
        }
        uint32_t op = h1_ud_op(ud);
        uint32_t gen = h1_ud_gen(ud);
        int32_t slot = h1_ud_slot(ud);
        int has_buf = (op == H1_OP_RECV) && ((flags & IORING_CQE_F_BUFFER) != 0);
        uint16_t bid = has_buf ? (uint16_t)(flags >> IORING_CQE_BUFFER_SHIFT) : 0U;
        if (slot < 0 || slot >= u->slot_cap || (u->uslots[slot].flags & H1_UF_IN_USE) == 0 ||
            u->uslots[slot].gen != gen) {
            if (has_buf) h1_uring_recycle_bid(u, bid);
            continue;
        }
        h1_uslot_t *s = &u->uslots[slot];
        if (op == H1_OP_RECV) {
            if ((flags & IORING_CQE_F_MORE) == 0) s->flags &= (uint8_t)~H1_UF_RECV_ARMED;
            if (res == -EINVAL && u->recv_multishot) {
                if (has_buf) h1_uring_recycle_bid(u, bid);
                u->recv_multishot = 0;
                (void)h1_uring_arm_recv(u, slot);
                continue;
            }
            if (res == -ENOBUFS) {
                if (has_buf) h1_uring_recycle_bid(u, bid);
                u->enobufs_seen = 1;
                h1_uring_rearm_enqueue(u, slot);
                continue;
            }
            if (s->flags & H1_UF_CLOSING) {
                if (has_buf) h1_uring_recycle_bid(u, bid);
                if ((s->flags & (H1_UF_RECV_ARMED | H1_UF_SEND_ACTIVE)) == 0) {
                    h1_uring_finish_close(s);
                    kinds.data[*out_n] = H1_UEV_CLOSED;
                    slots.data[*out_n] = slot;
                    aux.data[(*out_n)++] = 0;
                }
                continue;
            }
            if (res <= 0) {
                if (has_buf) h1_uring_recycle_bid(u, bid);
                kinds.data[*out_n] = (res == 0) ? H1_UEV_EOF : H1_UEV_ERR;
                slots.data[*out_n] = slot;
                aux.data[(*out_n)++] = 0;
                continue;
            }
            int32_t ridx = u->ready_pbuf_n++;
            u->ready_pbuf[ridx].bid = bid;
            u->ready_pbuf[ridx].has_buf = (uint16_t)(has_buf ? 1 : 0);
            u->ready_pbuf[ridx].len = res;
            kinds.data[*out_n] = H1_UEV_RECV;
            slots.data[*out_n] = slot;
            aux.data[(*out_n)++] = (ridx << 20) | (res & 0xFFFFF);
            if ((s->flags & H1_UF_RECV_ARMED) == 0) (void)h1_uring_arm_recv(u, slot);
        } else if (op == H1_OP_SEND) {
            if (res <= 0) {
                if (res == -EAGAIN || res == -EINTR) {
                    h1_uring_resubmit_send(u, slot, kinds, slots, aux, out_n);
                    continue;
                }
                h1_uring_release_tx(u, s);
                s->flags &= (uint8_t)~H1_UF_SEND_ACTIVE;
                if (s->flags & H1_UF_CLOSING) {
                    if ((s->flags & H1_UF_RECV_ARMED) == 0) {
                        h1_uring_finish_close(s);
                        kinds.data[*out_n] = H1_UEV_CLOSED;
                        slots.data[*out_n] = slot;
                        aux.data[(*out_n)++] = 0;
                    }
                } else {
                    kinds.data[*out_n] = H1_UEV_ERR;
                    slots.data[*out_n] = slot;
                    aux.data[(*out_n)++] = 0;
                }
                continue;
            }
            if ((uint32_t)res < s->tx_len - s->tx_off) {
                s->tx_off += (uint32_t)res;
                h1_uring_resubmit_send(u, slot, kinds, slots, aux, out_n);
                continue;
            }
            h1_uring_release_tx(u, s);
            s->flags &= (uint8_t)~H1_UF_SEND_ACTIVE;
            if (s->flags & H1_UF_CLOSING) {
                if ((s->flags & H1_UF_RECV_ARMED) == 0) {
                    h1_uring_finish_close(s);
                    kinds.data[*out_n] = H1_UEV_CLOSED;
                    slots.data[*out_n] = slot;
                    aux.data[(*out_n)++] = 0;
                }
            } else {
                kinds.data[*out_n] = H1_UEV_SEND_DONE;
                slots.data[*out_n] = slot;
                aux.data[(*out_n)++] = 0;
            }
        } else if (op == H1_OP_CANCEL) {
            s->flags &= (uint8_t)~H1_UF_CANCEL_SENT;
            if ((s->flags & (H1_UF_RECV_ARMED | H1_UF_SEND_ACTIVE)) == 0) {
                h1_uring_finish_close(s);
                kinds.data[*out_n] = H1_UEV_CLOSED;
                slots.data[*out_n] = slot;
                aux.data[(*out_n)++] = 0;
            }
        }
    }
    __atomic_store_n(u->cq_head, head, __ATOMIC_RELEASE);
}

static void h1_uring_destroy_inner(h1_uring_t *u) {
    if (u->ring_fd >= 0) {
        if (u->pbuf_registered) {
            struct h1_uring_buf_reg reg;
            memset(&reg, 0, sizeof(reg));
            reg.bgid = H1_URING_BGID;
            (void)syscall(__NR_io_uring_register, u->ring_fd, IORING_UNREGISTER_PBUF_RING, &reg, 1);
        }
        close(u->ring_fd);
    }
    if (u->uslots) {
        for (int32_t i = 0; i < u->slot_cap; i++) {
            if (u->uslots[i].tx_is_heap && u->uslots[i].tx_ptr) free(u->uslots[i].tx_ptr);
            if (u->uslots[i].fd >= 0) close(u->uslots[i].fd);
        }
        free(u->uslots);
    }
    if (u->sqes_ptr) munmap(u->sqes_ptr, u->sqes_sz);
    if (!u->single_mmap && u->cq_ring_ptr) munmap(u->cq_ring_ptr, u->cq_ring_sz);
    if (u->sq_ring_ptr) munmap(u->sq_ring_ptr, u->sq_ring_sz);
    if (u->pbuf_slab) munmap(u->pbuf_slab, u->pbuf_slab_sz);
    if (u->pbuf_hdr) munmap(u->pbuf_hdr, u->pbuf_ring_sz);
    if (u->tx_pool_mem) munmap(u->tx_pool_mem, u->tx_pool_sz);
    if (u->rearm_q) free(u->rearm_q);
    free(u);
}

uint64_t wing_h1_uring_create(int64_t lis_fd, int32_t max_conns, uint32_t ring_entries, uint32_t pbuf_entries,
                              uint32_t pbuf_size, int32_t tcp_nodelay, int32_t *out_inline_send) {
    (void)pthread_once(&g_h1_sig_once, h1_install_signals_once);
    if (out_inline_send) *out_inline_send = 1;
    if (lis_fd <= 0) return 0;
    if (max_conns < 1) max_conns = 4096;
    if (max_conns > H1_MAX_CONNS_HARD) max_conns = H1_MAX_CONNS_HARD;
    ring_entries = h1_round_pow2(ring_entries < 32U ? 512U : (ring_entries > 32768U ? 32768U : ring_entries));
    pbuf_entries = h1_round_pow2(pbuf_entries < 16U ? 64U : (pbuf_entries > 32768U ? 32768U : pbuf_entries));
    if (pbuf_size < 512U) pbuf_size = 4096U;
    if (pbuf_size > 65536U) pbuf_size = 65536U;

    const uint32_t cands[4] = {
        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_SUBMIT_ALL |
            IORING_SETUP_CQSIZE,
        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_SUBMIT_ALL,
        IORING_SETUP_COOP_TASKRUN,
        0U,
    };
    struct io_uring_params params;
    long fd = -1;
    for (int i = 0; i < 4; i++) {
        memset(&params, 0, sizeof(params));
        params.flags = cands[i];
        if (params.flags & IORING_SETUP_CQSIZE) params.cq_entries = ring_entries * 4U;
        fd = syscall(__NR_io_uring_setup, ring_entries, &params);
        if (fd >= 0) break;
        if (errno != EINVAL) return 0;
    }
    if (fd < 0) return 0;

    h1_uring_t *u = (h1_uring_t *)calloc(1, sizeof(h1_uring_t));
    if (!u) {
        close((int)fd);
        return 0;
    }
    u->lis_fd = (int32_t)lis_fd;
    u->ring_fd = (int32_t)fd;
    u->max_conns = max_conns;
    u->features = params.features;
    u->sq_entries = params.sq_entries;
    u->cq_entries = params.cq_entries;

    size_t sring_sz = params.sq_off.array + (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cring_sz = params.cq_off.cqes + (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
        u->single_mmap = 1;
    }
    u->sq_ring_sz = sring_sz;
    u->cq_ring_sz = cring_sz;
    u->sqes_sz = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);

    u->sq_ring_ptr = mmap(NULL, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, u->ring_fd, IORING_OFF_SQ_RING);
    if (u->sq_ring_ptr == MAP_FAILED) {
        u->sq_ring_ptr = NULL;
        goto fail;
    }
    u->cq_ring_ptr = u->single_mmap
                         ? u->sq_ring_ptr
                         : mmap(NULL, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, u->ring_fd, IORING_OFF_CQ_RING);
    if (u->cq_ring_ptr == MAP_FAILED) {
        u->cq_ring_ptr = NULL;
        goto fail;
    }
    u->sqes_ptr =
        (struct io_uring_sqe *)mmap(NULL, u->sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED, u->ring_fd, IORING_OFF_SQES);
    if (u->sqes_ptr == MAP_FAILED) {
        u->sqes_ptr = NULL;
        goto fail;
    }
    uint8_t *sq_base = (uint8_t *)u->sq_ring_ptr;
    uint8_t *cq_base = (uint8_t *)u->cq_ring_ptr;
    u->sq_head = (uint32_t *)(sq_base + params.sq_off.head);
    u->sq_tail = (uint32_t *)(sq_base + params.sq_off.tail);
    u->sq_ring_mask = (uint32_t *)(sq_base + params.sq_off.ring_mask);
    u->sq_flags = (uint32_t *)(sq_base + params.sq_off.flags);
    u->sq_array = (uint32_t *)(sq_base + params.sq_off.array);
    u->cq_head = (uint32_t *)(cq_base + params.cq_off.head);
    u->cq_tail = (uint32_t *)(cq_base + params.cq_off.tail);
    u->cq_ring_mask = (uint32_t *)(cq_base + params.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)(cq_base + params.cq_off.cqes);
    u->sq_pending_tail = *u->sq_tail;

    u->pbuf_entries = pbuf_entries;
    u->pbuf_size = pbuf_size;
    u->pbuf_ring_sz = (size_t)pbuf_entries * sizeof(h1_pbuf_desc);
    if (u->pbuf_ring_sz < 4096U) u->pbuf_ring_sz = 4096U;
    u->pbuf_slab_sz = (size_t)pbuf_entries * (size_t)pbuf_size;
    void *rmem = mmap(NULL, u->pbuf_ring_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *smem = mmap(NULL, u->pbuf_slab_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rmem == MAP_FAILED || smem == MAP_FAILED) {
        if (rmem != MAP_FAILED) munmap(rmem, u->pbuf_ring_sz);
        if (smem != MAP_FAILED) munmap(smem, u->pbuf_slab_sz);
        goto fail;
    }
    u->pbuf_hdr = (h1_pbuf_ring_hdr *)rmem;
    u->pbuf_slab = (uint8_t *)smem;
    for (uint32_t i = 0; i < pbuf_entries; i++) {
        u->pbuf_hdr->bufs[i].addr = (uint64_t)(uintptr_t)(u->pbuf_slab + (size_t)i * pbuf_size);
        u->pbuf_hdr->bufs[i].len = pbuf_size;
        u->pbuf_hdr->bufs[i].bid = (uint16_t)i;
    }
    u->pbuf_pending_tail = (uint16_t)pbuf_entries;
    __atomic_store_n(&u->pbuf_hdr->tail, u->pbuf_pending_tail, __ATOMIC_RELEASE);
    struct h1_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = (uint64_t)(uintptr_t)u->pbuf_hdr;
    reg.ring_entries = pbuf_entries;
    reg.bgid = H1_URING_BGID;
    if (syscall(__NR_io_uring_register, u->ring_fd, IORING_REGISTER_PBUF_RING, &reg, 1) < 0) goto fail;
    u->pbuf_registered = 1;

    u->rearm_cap = (int32_t)h1_round_pow2((uint32_t)max_conns + 16U);
    if (u->rearm_cap > 65536) u->rearm_cap = 65536;
    u->rearm_q = (int32_t *)malloc((size_t)u->rearm_cap * sizeof(int32_t));
    if (!u->rearm_q) goto fail;

    u->accept_multishot = 1;
    u->recv_multishot = 1;
    if (tcp_nodelay) {
        int one = 1;
        (void)setsockopt(u->lis_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    const char *env_batch = getenv("H1_URING_BATCH_SEND");
    const char *env_inline = getenv("H1_URING_INLINE_SEND");
    if ((env_batch && env_batch[0] == '1') || (env_inline && env_inline[0] == '0')) {
        if (out_inline_send) *out_inline_send = 0;
        if (h1_uring_ensure_tx_pool(u) != 0) goto fail;
    }
    h1_uring_arm_accept(u);

    pthread_mutex_lock(&g_h1_ring_lock);
    uint64_t handle = 0;
    for (int i = 0; i < H1_MAX_RINGS; i++) {
        if (g_h1_rings[i] == NULL) {
            uint32_t gen = g_h1_next_gen++;
            if (gen == 0U) gen = g_h1_next_gen++;
            handle = ((uint64_t)gen << 16) | (uint64_t)(i + 1);
            u->handle = handle;
            g_h1_rings[i] = u;
            break;
        }
    }
    pthread_mutex_unlock(&g_h1_ring_lock);
    if (handle == 0) goto fail;
    tls_uhandle = handle;
    tls_uring = u;
    return handle;
fail:
    h1_uring_destroy_inner(u);
    return 0;
}

void wing_h1_uring_destroy(uint64_t handle) {
    if (handle == 0) return;
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_RINGS) return;
    h1_uring_t *u = NULL;
    pthread_mutex_lock(&g_h1_ring_lock);
    if (g_h1_rings[idx - 1] != NULL && g_h1_rings[idx - 1]->handle == handle) {
        u = g_h1_rings[idx - 1];
        g_h1_rings[idx - 1] = NULL;
    }
    pthread_mutex_unlock(&g_h1_ring_lock);
    if (!u) return;
    if (tls_uhandle == handle) {
        tls_uhandle = 0;
        tls_uring = NULL;
    }
    h1_uring_destroy_inner(u);
}

int32_t wing_h1_uring_bind_slot(uint64_t handle, int32_t slot, int64_t fd) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u || slot < 0 || slot >= u->max_conns || fd < 0) return -1;
    if (slot >= u->slot_cap) {
        int32_t ncap = u->slot_cap > 0 ? u->slot_cap : 256;
        while (ncap <= slot)
            ncap = ncap < (u->max_conns / 2) ? (ncap * 2) : u->max_conns;
        h1_uslot_t *ns = (h1_uslot_t *)realloc(u->uslots, (size_t)ncap * sizeof(h1_uslot_t));
        if (!ns) return -1;
        for (int32_t i = u->slot_cap; i < ncap; i++) {
            memset(&ns[i], 0, sizeof(h1_uslot_t));
            ns[i].fd = -1;
            ns[i].tx_slot = H1_NO_TX_SLOT;
        }
        u->uslots = ns;
        u->slot_cap = ncap;
    }
    h1_uslot_t *s = &u->uslots[slot];
    s->fd = (int32_t)fd;
    s->gen = (s->gen + 1U) ? (s->gen + 1U) : 1U;
    s->flags = H1_UF_IN_USE;
    s->tx_slot = H1_NO_TX_SLOT;
    s->tx_ptr = NULL;
    s->tx_off = 0;
    s->tx_len = 0;
    s->tx_is_heap = 0;
    (void)h1_uring_arm_recv(u, slot);
    return 0;
}

int32_t wing_h1_uring_poll(uint64_t handle, h1_bytes_rw out_kinds, h1_i32_rw out_slots, h1_i32_rw out_aux,
                           int32_t timeout_ms) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u || !out_kinds.data || !out_slots.data || !out_aux.data) return -1;
    for (int32_t i = 0; i < u->ready_pbuf_n; i++) {
        if (u->ready_pbuf[i].has_buf) {
            h1_uring_recycle_bid(u, u->ready_pbuf[i].bid);
            u->ready_pbuf[i].has_buf = 0;
        }
    }
    u->ready_pbuf_n = 0;
    if (__builtin_expect(u->cancel_pending_count > 0, 0)) h1_uring_retry_cancels(u);

    int32_t max_ev = (int32_t)(out_kinds.len < out_slots.len ? out_kinds.len : out_slots.len);
    if (out_aux.len < max_ev) max_ev = (int32_t)out_aux.len;
    if (max_ev > H1_READY_CAP) max_ev = H1_READY_CAP;
    if (max_ev <= 0) return -1;

    int32_t out_n = 0;
    u->enobufs_seen = 0;
    h1_uring_drain_cqes(u, out_kinds, out_slots, out_aux, max_ev, &out_n);
    if (out_n == 0) {
        h1_uring_drain_rearms(u);
        for (int pass = 0; pass < 4 && out_n == 0 && !u->enobufs_seen && u->rearm_head != u->rearm_tail; pass++) {
            h1_uring_flush_sq(u, 0U, -1);
            h1_uring_drain_cqes(u, out_kinds, out_slots, out_aux, max_ev, &out_n);
            if (out_n > 0 || u->enobufs_seen) break;
            int32_t prev = u->recvs_queued;
            h1_uring_drain_rearms(u);
            if (u->recvs_queued == prev) break;
        }
        if (out_n == 0) {
            h1_uring_flush_sq(u, 1U, (int64_t)timeout_ms);
            h1_uring_drain_cqes(u, out_kinds, out_slots, out_aux, max_ev, &out_n);
            if (__builtin_expect(u->cancel_pending_count > 0, 0)) h1_uring_retry_cancels(u);
        }
    }
    return out_n;
}

int32_t wing_h1_uring_take_rx(uint64_t handle, int32_t rx_idx, h1_bytes_rw dst) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u || rx_idx < 0 || rx_idx >= u->ready_pbuf_n) return -1;
    h1_ready_pbuf_t *pb = &u->ready_pbuf[rx_idx];
    int32_t len = pb->len;
    int32_t copied = 0;
    if (pb->has_buf) {
        if (dst.data && dst.len >= len && len > 0) {
            memcpy(dst.data, u->pbuf_slab + (size_t)pb->bid * u->pbuf_size, (size_t)len);
            copied = len;
        }
        h1_uring_recycle_bid(u, pb->bid);
        pb->has_buf = 0;
    }
    return copied;
}

int32_t wing_h1_uring_submit_send(uint64_t handle, int32_t slot, h1_bytes_ro data) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u || slot < 0 || slot >= u->slot_cap || !data.data || data.len <= 0 || data.len > 0x3FFFFFFF) return -1;
    h1_uslot_t *s = &u->uslots[slot];
    if ((s->flags & H1_UF_IN_USE) == 0 || (s->flags & (H1_UF_SEND_ACTIVE | H1_UF_CLOSING)) != 0) return -1;
    struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
    if (!sqe) return -1;

    uint32_t len = (uint32_t)data.len;
    uint8_t *ptr = NULL;
    uint16_t tslot = H1_NO_TX_SLOT;
    uint8_t is_heap = 0;
    if (len <= H1_TX_SLOT_SIZE && (u->tx_pool_mem != NULL || h1_uring_ensure_tx_pool(u) == 0) && u->tx_free_top > 0) {
        tslot = u->tx_free[--u->tx_free_top];
        ptr = u->tx_pool_mem + (size_t)tslot * H1_TX_SLOT_SIZE;
    } else {
        ptr = (uint8_t *)malloc((size_t)len);
        if (!ptr) return -1;
        is_heap = 1;
    }
    memcpy(ptr, data.data, (size_t)len);
    s->tx_ptr = ptr;
    s->tx_off = 0;
    s->tx_len = len;
    s->tx_slot = tslot;
    s->tx_is_heap = is_heap;
    sqe->opcode = IORING_OP_SEND;
    sqe->fd = s->fd;
    sqe->addr = (uint64_t)(uintptr_t)ptr;
    sqe->len = len;
    sqe->msg_flags = MSG_NOSIGNAL;
    sqe->user_data = h1_pack_ud(s->gen, H1_OP_SEND, slot);
    s->flags |= H1_UF_SEND_ACTIVE;
    return 0;
}

int32_t wing_h1_uring_close_slot(uint64_t handle, int32_t slot) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u || slot < 0 || slot >= u->slot_cap) return 1;
    return h1_uring_request_close(u, slot);
}

void wing_h1_uring_stop_accept(uint64_t handle) {
    h1_uring_t *u = h1_lookup_ring(handle);
    if (!u) return;
    u->stopping = 1;
    if (u->accept_armed && !u->accept_cancel_sent) {
        struct io_uring_sqe *sqe = h1_uring_get_sqe(u);
        if (sqe) {
            sqe->opcode = IORING_OP_ASYNC_CANCEL;
            sqe->addr = H1_ACCEPT_UD;
            sqe->user_data = 0;
            u->accept_cancel_sent = 1;
        }
    }
}

#else

int32_t wing_h1_loop_install_signals(void) { return 0; }
void wing_h1_loop_request_stop(void) {}
void wing_h1_loop_reset_stop(void) {}
int32_t wing_h1_loop_stop_requested(void) { return 0; }
int32_t wing_h1_loop_pin_cpu(int32_t cpu_id) {
    (void)cpu_id;
    return 0;
}
void wing_h1_loop_now(int64_t *out_rt_sec, int64_t *out_mono_ms) {
    if (out_rt_sec) *out_rt_sec = 0;
    if (out_mono_ms) *out_mono_ms = 0;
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
void wing_h1_loop_close_listener(int64_t fd) { (void)fd; }
int32_t wing_h1_loop_backend_available(int32_t backend) {
    (void)backend;
    return 0;
}
int64_t wing_h1_loop_accept_nb(int64_t lis_fd, int32_t tcp_nodelay) {
    (void)lis_fd;
    (void)tcp_nodelay;
    return -1;
}
int32_t wing_h1_loop_recv_nb(int64_t fd, h1_bytes_rw dst) {
    (void)fd;
    (void)dst;
    return -1;
}
int32_t wing_h1_loop_send_nb(int64_t fd, h1_bytes_ro src, int32_t send_more) {
    (void)fd;
    (void)src;
    (void)send_more;
    return -1;
}
int32_t wing_h1_loop_poll_fds(h1_i64_ro fds, h1_bytes_rw ev_io, int32_t nfds, int32_t timeout_ms) {
    (void)fds;
    (void)ev_io;
    (void)nfds;
    (void)timeout_ms;
    return -1;
}
int64_t wing_h1_loop_ep_create(int64_t lis_fd, int32_t tcp_nodelay) {
    (void)lis_fd;
    (void)tcp_nodelay;
    return -1;
}
int32_t wing_h1_loop_ep_ctl(int64_t epfd, int32_t op, int64_t fd, uint8_t ev_mask, int32_t slot) {
    (void)epfd;
    (void)op;
    (void)fd;
    (void)ev_mask;
    (void)slot;
    return -1;
}
int32_t wing_h1_loop_ep_wait(int64_t epfd, h1_i32_rw out_slots, h1_bytes_rw out_events, int32_t timeout_ms) {
    (void)epfd;
    (void)out_slots;
    (void)out_events;
    (void)timeout_ms;
    return -1;
}
uint64_t wing_h1_uring_create(int64_t lis_fd, int32_t max_conns, uint32_t ring_entries, uint32_t pbuf_entries,
                              uint32_t pbuf_size, int32_t tcp_nodelay, int32_t *out_inline_send) {
    (void)lis_fd;
    (void)max_conns;
    (void)ring_entries;
    (void)pbuf_entries;
    (void)pbuf_size;
    (void)tcp_nodelay;
    if (out_inline_send) *out_inline_send = 1;
    return 0;
}
void wing_h1_uring_destroy(uint64_t handle) { (void)handle; }
int32_t wing_h1_uring_bind_slot(uint64_t handle, int32_t slot, int64_t fd) {
    (void)handle;
    (void)slot;
    (void)fd;
    return -1;
}
int32_t wing_h1_uring_poll(uint64_t handle, h1_bytes_rw out_kinds, h1_i32_rw out_slots, h1_i32_rw out_aux,
                           int32_t timeout_ms) {
    (void)handle;
    (void)out_kinds;
    (void)out_slots;
    (void)out_aux;
    (void)timeout_ms;
    return -1;
}
int32_t wing_h1_uring_take_rx(uint64_t handle, int32_t rx_idx, h1_bytes_rw dst) {
    (void)handle;
    (void)rx_idx;
    (void)dst;
    return -1;
}
int32_t wing_h1_uring_submit_send(uint64_t handle, int32_t slot, h1_bytes_ro data) {
    (void)handle;
    (void)slot;
    (void)data;
    return -1;
}
int32_t wing_h1_uring_close_slot(uint64_t handle, int32_t slot) {
    (void)handle;
    (void)slot;
    return 1;
}
void wing_h1_uring_stop_accept(uint64_t handle) { (void)handle; }

#endif
