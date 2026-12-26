// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Portable poll/WSAPoll fallback reactor shim for wing_h1 on Windows and macOS/BSD.
// Exports the exact same ABI as shim/h1_loop_linux.c with zero external dependencies.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define WIN32_LEAN_AND_MEAN
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <signal.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET h1_sock_t;
#define H1_INVALID_SOCK INVALID_SOCKET
#define h1_sock_close(s) closesocket(s)
#define h1_poll_fn WSAPoll
typedef WSAPOLLFD h1_pollfd_t;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int h1_sock_t;
#define H1_INVALID_SOCK (-1)
#define h1_sock_close(s) close(s)
#define h1_poll_fn poll
typedef struct pollfd h1_pollfd_t;
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#define H1_BACKEND_PORTABLE 3
#define H1_MAX_LOOPS 256
#define H1_INIT_CONNS 64
#define H1_F_IN_USE (1U << 0)
#define H1_F_CLOSE_AFTER_SEND (1U << 1)

typedef struct {
    h1_sock_t fd;
    uint8_t *rx_buf;
    uint32_t rx_len;
    uint32_t rx_cap;
    uint8_t *tx_buf;
    uint32_t tx_off;
    uint32_t tx_len;
    uint32_t tx_cap;
    int64_t last_active_sec;
    uint8_t flags;
} h1_pconn_t;

typedef struct {
    uint64_t handle;
    h1_sock_t lis_fd;
    int32_t max_conns;
    int32_t conn_cap;
    int32_t active_count;
    int32_t tcp_nodelay;
    int32_t stopping;
    int32_t drain_started;
    int64_t idle_timeout_sec;
    int64_t drain_timeout_ms;
    int64_t drain_deadline_ms;
    int64_t max_rx_bytes;
    int64_t now_sec;
    int64_t now_mono_sec;
    int64_t last_sweep_sec;
    h1_pconn_t *conns;
    h1_pollfd_t *pfds;
    int32_t *pfd_slots;
} h1_ploop_t;

static volatile sig_atomic_t g_h1p_stop = 0;
static volatile sig_atomic_t g_h1p_sig_init = 0;
static h1_ploop_t *g_h1p_loops[H1_MAX_LOOPS];
static uint32_t g_h1p_next_gen = 1;

#ifdef _WIN32
static CRITICAL_SECTION g_h1p_lock;
static INIT_ONCE g_h1p_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK h1p_init_lock_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_h1p_lock);
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    return TRUE;
}
static void h1p_lock(void) {
    InitOnceExecuteOnce(&g_h1p_once, h1p_init_lock_cb, NULL, NULL);
    EnterCriticalSection(&g_h1p_lock);
}
static void h1p_unlock(void) { LeaveCriticalSection(&g_h1p_lock); }
static int h1p_would_block(void) {
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINTR;
}
#else
static pthread_mutex_t g_h1p_lock = PTHREAD_MUTEX_INITIALIZER;
static void h1p_lock(void) { pthread_mutex_lock(&g_h1p_lock); }
static void h1p_unlock(void) { pthread_mutex_unlock(&g_h1p_lock); }
static int h1p_would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
#endif

static void h1p_on_stop(int sig) {
    (void)sig;
    g_h1p_stop = 1;
}

static void h1p_install_signals(void) {
    if (g_h1p_sig_init) return;
    g_h1p_sig_init = 1;
#ifdef _WIN32
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    signal(SIGTERM, h1p_on_stop);
    signal(SIGINT, h1p_on_stop);
#else
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, NULL);
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = h1p_on_stop;
    sigemptyset(&sa_stop.sa_mask);
    (void)sigaction(SIGTERM, &sa_stop, NULL);
    (void)sigaction(SIGINT, &sa_stop, NULL);
#endif
}

static void h1p_update_clock(h1_ploop_t *lp) {
    lp->now_sec = (int64_t)time(NULL);
#ifdef _WIN32
    lp->now_mono_sec = (int64_t)(GetTickCount64() / 1000ULL);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) lp->now_mono_sec = (int64_t)ts.tv_sec;
#endif
}

static int64_t h1p_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
#endif
}

static int h1p_set_nonblock(h1_sock_t s) {
#ifdef _WIN32
    u_long nb = 1;
    return ioctlsocket(s, FIONBIO, &nb);
#else
    int fl = fcntl(s, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(s, F_SETFL, fl | O_NONBLOCK);
#endif
}

static void h1p_set_nodelay(h1_sock_t s) {
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

static h1_ploop_t *h1p_lookup(uint64_t handle) {
    if (handle == 0) return NULL;
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_LOOPS) return NULL;
    h1p_lock();
    h1_ploop_t *lp = g_h1p_loops[idx - 1];
    if (!lp || lp->handle != handle) lp = NULL;
    h1p_unlock();
    return lp;
}

static void h1p_close_conn(h1_ploop_t *lp, int32_t slot) {
    h1_pconn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    if (c->rx_buf) free(c->rx_buf);
    if (c->tx_buf) free(c->tx_buf);
    if (c->fd != H1_INVALID_SOCK) h1_sock_close(c->fd);
    memset(c, 0, sizeof(*c));
    c->fd = H1_INVALID_SOCK;
    if (lp->active_count > 0) lp->active_count--;
}

static int h1p_grow(h1_ploop_t *lp, int32_t new_cap) {
    if (new_cap > lp->max_conns) new_cap = lp->max_conns;
    if (new_cap <= lp->conn_cap) return -1;
    h1_pconn_t *nc = (h1_pconn_t *)realloc(lp->conns, (size_t)new_cap * sizeof(h1_pconn_t));
    h1_pollfd_t *np = (h1_pollfd_t *)realloc(lp->pfds, (size_t)(new_cap + 1) * sizeof(h1_pollfd_t));
    int32_t *ns = (int32_t *)realloc(lp->pfd_slots, (size_t)(new_cap + 1) * sizeof(int32_t));
    if (!nc || !np || !ns) {
        if (nc) lp->conns = nc;
        if (np) lp->pfds = np;
        if (ns) lp->pfd_slots = ns;
        return -1;
    }
    lp->conns = nc;
    lp->pfds = np;
    lp->pfd_slots = ns;
    for (int32_t i = lp->conn_cap; i < new_cap; i++) {
        memset(&lp->conns[i], 0, sizeof(h1_pconn_t));
        lp->conns[i].fd = H1_INVALID_SOCK;
    }
    lp->conn_cap = new_cap;
    return 0;
}

static int h1p_append_buf(uint8_t **buf, uint32_t *len, uint32_t *cap, const uint8_t *src, uint32_t src_len,
                          int64_t limit) {
    if (src_len == 0) return 0;
    if ((int64_t)(*len) + (int64_t)src_len > limit) return -1;
    uint32_t need = *len + src_len;
    if (*cap < need) {
        uint32_t ncap = *cap > 0 ? *cap : 4096U;
        while (ncap < need)
            ncap = ncap > (UINT32_MAX / 2U) ? need : ncap * 2U;
        uint8_t *nb = (uint8_t *)realloc(*buf, (size_t)ncap);
        if (!nb) return -1;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, (size_t)src_len);
    *len = need;
    return 0;
}

static void h1p_set_cloexec(h1_sock_t s) {
#ifndef _WIN32
    int fl = fcntl(s, F_GETFD, 0);
    if (fl >= 0) (void)fcntl(s, F_SETFD, fl | FD_CLOEXEC);
#else
    (void)s;
#endif
}

static void h1p_on_peer_eof(h1_ploop_t *lp, int32_t slot) {
    h1_pconn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return;
    if (c->tx_len > c->tx_off) {
        c->flags |= H1_F_CLOSE_AFTER_SEND;
        return;
    }
    h1p_close_conn(lp, slot);
}

static int h1p_flush_tx(h1_ploop_t *lp, int32_t slot) {
    h1_pconn_t *c = &lp->conns[slot];
    while (c->tx_off < c->tx_len) {
        uint32_t rem = c->tx_len - c->tx_off;
        int chunk = rem > 0x3FFFFFFFU ? 0x3FFFFFFF : (int)rem;
        int n = (int)send(c->fd, (const char *)(c->tx_buf + c->tx_off), chunk,
#ifdef _WIN32
                          0
#else
                          MSG_NOSIGNAL
#endif
        );
        if (n > 0) {
            c->tx_off += (uint32_t)n;
            continue;
        }
        if (n < 0 && h1p_would_block()) return 0;
        h1p_close_conn(lp, slot);
        return -1;
    }
    free(c->tx_buf);
    c->tx_buf = NULL;
    c->tx_off = 0;
    c->tx_len = 0;
    c->tx_cap = 0;
    if (c->flags & H1_F_CLOSE_AFTER_SEND) {
        h1p_close_conn(lp, slot);
        return 1;
    }
    return 0;
}

static int h1p_slice_to_cstr(h1_bytes_ro s, char *out, size_t max_out) {
    if (max_out == 0) return -1;
    out[0] = '\0';
    if (s.len < 0 || (uint64_t)s.len >= (uint64_t)max_out) return -1;
    if (s.len == 0) return 0;
    if (!s.data || memchr(s.data, '\0', (size_t)s.len) != NULL) return -1;
    memcpy(out, s.data, (size_t)s.len);
    out[s.len] = '\0';
    return 0;
}

int32_t wing_h1_loop_install_signals(void) {
    h1p_install_signals();
    return 0;
}
void wing_h1_loop_request_stop(void) { g_h1p_stop = 1; }
void wing_h1_loop_reset_stop(void) { g_h1p_stop = 0; }
int32_t wing_h1_loop_stop_requested(void) { return g_h1p_stop ? 1 : 0; }
int32_t wing_h1_loop_pin_cpu(int32_t cpu_id) {
    (void)cpu_id;
    return 0;
}

int64_t wing_h1_loop_bind_listener(h1_bytes_ro host, uint16_t port, int32_t backlog, int32_t reuse_port) {
    h1p_install_signals();
    if (backlog <= 0) backlog = 1024;
    char host_buf[256];
    if (h1p_slice_to_cstr(host, host_buf, sizeof(host_buf)) != 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host_buf[0] == '\0' || strcmp(host_buf, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host_buf, &addr.sin_addr) != 1) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_INET;
        if (getaddrinfo(host_buf, NULL, &hints, &res) != 0 || !res) return -1;
        if (res->ai_addrlen > sizeof(addr)) {
            freeaddrinfo(res);
            return -1;
        }
        memcpy(&addr, res->ai_addr, res->ai_addrlen);
        addr.sin_port = htons(port);
        freeaddrinfo(res);
    }
    h1_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == H1_INVALID_SOCK) return -1;
    h1p_set_cloexec(s);
    int one = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#if !defined(_WIN32) && defined(SO_REUSEPORT)
    if (reuse_port) (void)setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#else
    (void)reuse_port;
#endif
    h1p_set_nodelay(s);
    if (h1p_set_nonblock(s) != 0) {
        h1_sock_close(s);
        return -1;
    }
    if (bind(s, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        h1_sock_close(s);
        return -1;
    }
    if (listen(s, (int)backlog) != 0) {
        h1_sock_close(s);
        return -1;
    }
    return (int64_t)s;
}

uint16_t wing_h1_loop_listener_port(int64_t lis_fd) {
    if (lis_fd < 0) return 0;
    struct sockaddr_in addr;
    socklen_t slen = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname((h1_sock_t)lis_fd, (struct sockaddr *)&addr, &slen) != 0) return 0;
    return ntohs(addr.sin_port);
}

void wing_h1_loop_close_listener(int64_t lis_fd) {
    if (lis_fd >= 0) h1_sock_close((h1_sock_t)lis_fd);
}

int32_t wing_h1_loop_backend_available(int32_t backend) {
    return (backend == 0 || backend == H1_BACKEND_PORTABLE) ? 1 : 0;
}

uint64_t wing_h1_loop_create(int64_t lis_fd, int32_t backend, int32_t max_conns, uint32_t idle_timeout_ms,
                             uint32_t drain_timeout_ms, int64_t max_rx_bytes, uint32_t ring_entries,
                             uint32_t pbuf_entries, uint32_t pbuf_size, int32_t tcp_nodelay, int32_t *out_backend) {
    (void)backend;
    (void)ring_entries;
    (void)pbuf_entries;
    (void)pbuf_size;
    h1p_install_signals();
    if (out_backend) *out_backend = 0;
    if (lis_fd < 0) return 0;
    if (max_conns < 1) max_conns = 1024;
    if (max_rx_bytes < 4096) max_rx_bytes = 10493952;
    if (max_rx_bytes > 0x3FFFFFFF) max_rx_bytes = 0x3FFFFFFF;
    h1_ploop_t *lp = (h1_ploop_t *)calloc(1, sizeof(h1_ploop_t));
    if (!lp) return 0;
    lp->lis_fd = (h1_sock_t)lis_fd;
    lp->max_conns = max_conns;
    lp->tcp_nodelay = tcp_nodelay ? 1 : 0;
    lp->idle_timeout_sec = (int64_t)(((uint64_t)idle_timeout_ms + 999ULL) / 1000ULL);
    lp->drain_timeout_ms = (int64_t)drain_timeout_ms;
    lp->max_rx_bytes = max_rx_bytes;
    h1p_update_clock(lp);
    lp->last_sweep_sec = lp->now_mono_sec;
    if (h1p_grow(lp, max_conns < H1_INIT_CONNS ? max_conns : H1_INIT_CONNS) != 0) {
        free(lp->conns);
        free(lp->pfds);
        free(lp->pfd_slots);
        free(lp);
        return 0;
    }
    h1p_lock();
    uint64_t handle = 0;
    for (int i = 0; i < H1_MAX_LOOPS; i++) {
        if (!g_h1p_loops[i]) {
            uint32_t gen = g_h1p_next_gen++;
            if (gen == 0U) gen = g_h1p_next_gen++;
            handle = ((uint64_t)gen << 16) | (uint64_t)(i + 1);
            lp->handle = handle;
            g_h1p_loops[i] = lp;
            break;
        }
    }
    h1p_unlock();
    if (handle == 0) {
        free(lp->conns);
        free(lp->pfds);
        free(lp->pfd_slots);
        free(lp);
        return 0;
    }
    if (out_backend) *out_backend = H1_BACKEND_PORTABLE;
    return handle;
}

void wing_h1_loop_destroy(uint64_t handle) {
    if (handle == 0) return;
    uint32_t idx = (uint32_t)(handle & 0xFFFFU);
    if (idx == 0 || idx > H1_MAX_LOOPS) return;
    h1p_lock();
    h1_ploop_t *lp = g_h1p_loops[idx - 1];
    if (lp && lp->handle == handle) {
        g_h1p_loops[idx - 1] = NULL;
    } else {
        lp = NULL;
    }
    h1p_unlock();
    if (!lp) return;
    for (int32_t i = 0; i < lp->conn_cap; i++)
        h1p_close_conn(lp, i);
    free(lp->conns);
    free(lp->pfds);
    free(lp->pfd_slots);
    free(lp);
}

static void h1p_accept_all(h1_ploop_t *lp) {
    for (;;) {
        h1_sock_t cfd = accept(lp->lis_fd, NULL, NULL);
        if (cfd == H1_INVALID_SOCK) break;
        h1p_set_cloexec(cfd);
        (void)h1p_set_nonblock(cfd);
        if (lp->tcp_nodelay) h1p_set_nodelay(cfd);
        int32_t slot = -1;
        for (int32_t i = 0; i < lp->conn_cap; i++) {
            if ((lp->conns[i].flags & H1_F_IN_USE) == 0) {
                slot = i;
                break;
            }
        }
        if (slot < 0 && lp->conn_cap < lp->max_conns) {
            int32_t prev = lp->conn_cap;
            if (h1p_grow(lp, lp->conn_cap * 2) == 0) slot = prev;
        }
        if (slot < 0) {
            h1_sock_close(cfd);
            break;
        }
        lp->conns[slot].fd = cfd;
        lp->conns[slot].last_active_sec = lp->now_mono_sec;
        lp->conns[slot].flags = H1_F_IN_USE;
        lp->active_count++;
    }
}

int32_t wing_h1_loop_poll(uint64_t handle, h1_i32_rw out_slots, int32_t timeout_ms, int64_t *out_now_sec) {
    h1_ploop_t *lp = h1p_lookup(handle);
    if (!lp || !out_slots.data || out_slots.len <= 0) return -1;
    if (g_h1p_stop && !lp->drain_started) {
        lp->drain_started = 1;
        lp->stopping = 1;
        lp->drain_deadline_ms = h1p_now_ms() + lp->drain_timeout_ms;
        for (int32_t i = 0; i < lp->conn_cap; i++) {
            h1_pconn_t *c = &lp->conns[i];
            if ((c->flags & H1_F_IN_USE) == 0) continue;
            if (c->tx_len > c->tx_off) {
                c->flags |= H1_F_CLOSE_AFTER_SEND;
            } else {
                h1p_close_conn(lp, i);
            }
        }
    }
    if (lp->drain_started && (lp->active_count == 0 || h1p_now_ms() >= lp->drain_deadline_ms)) {
        return -2;
    }

    int32_t nfds = 0;
    if (!lp->stopping) {
        lp->pfds[nfds].fd = lp->lis_fd;
        lp->pfds[nfds].events = POLLIN;
        lp->pfds[nfds].revents = 0;
        lp->pfd_slots[nfds] = -1;
        nfds++;
    }
    for (int32_t i = 0; i < lp->conn_cap; i++) {
        h1_pconn_t *c = &lp->conns[i];
        if ((c->flags & H1_F_IN_USE) == 0) continue;
        short ev = 0;
        if ((c->flags & H1_F_CLOSE_AFTER_SEND) == 0) ev |= POLLIN;
        if (c->tx_len > c->tx_off) ev |= POLLOUT;
        lp->pfds[nfds].fd = c->fd;
        lp->pfds[nfds].events = ev;
        lp->pfds[nfds].revents = 0;
        lp->pfd_slots[nfds] = i;
        nfds++;
    }
    if (nfds == 0) return 0;
    int pr = h1_poll_fn(lp->pfds, (unsigned long)nfds, timeout_ms);
    h1p_update_clock(lp);
    if (out_now_sec) *out_now_sec = lp->now_sec;
    if (pr < 0) return 0;

    int32_t out_n = 0;
    for (int32_t i = 0; i < nfds; i++) {
        short re = lp->pfds[i].revents;
        if (re == 0) continue;
        int32_t slot = lp->pfd_slots[i];
        if (slot < 0) {
            if (!lp->stopping) h1p_accept_all(lp);
            continue;
        }
        h1_pconn_t *c = &lp->conns[slot];
        if ((c->flags & H1_F_IN_USE) == 0) continue;
        if ((re & POLLOUT) != 0 && c->tx_len > c->tx_off) {
            if (h1p_flush_tx(lp, slot) != 0) continue;
        }
        if ((re & POLLNVAL) != 0) {
            h1p_close_conn(lp, slot);
            continue;
        }
        if (((re & POLLIN) != 0 || ((re & POLLHUP) != 0 && c->rx_len > 0)) &&
            (c->flags & H1_F_CLOSE_AFTER_SEND) == 0) {
            if (out_n < out_slots.len) {
                c->last_active_sec = lp->now_mono_sec;
                out_slots.data[out_n++] = slot;
            }
            continue;
        }
        if ((re & POLLERR) != 0) {
            h1p_close_conn(lp, slot);
        } else if ((re & POLLHUP) != 0) {
            h1p_on_peer_eof(lp, slot);
        }
    }
    if (lp->idle_timeout_sec > 0 && lp->now_mono_sec != lp->last_sweep_sec) {
        lp->last_sweep_sec = lp->now_mono_sec;
        for (int32_t i = 0; i < lp->conn_cap; i++) {
            h1_pconn_t *c = &lp->conns[i];
            if ((c->flags & H1_F_IN_USE) != 0 && lp->now_mono_sec - c->last_active_sec >= lp->idle_timeout_sec) {
                h1p_close_conn(lp, i);
            }
        }
    }
    return out_n;
}

int32_t wing_h1_loop_read_rx(uint64_t handle, int32_t slot, h1_bytes_rw dst, int32_t *out_slot) {
    h1_ploop_t *lp = h1p_lookup(handle);
    if (out_slot) *out_slot = slot;
    if (!lp || !dst.data || dst.len <= 0 || slot < 0 || slot >= lp->conn_cap) return 0;
    h1_pconn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return 0;
    if ((int64_t)c->rx_len >= dst.len) {
        int64_t room = lp->max_rx_bytes - (int64_t)c->rx_len;
        if (room <= 0) {
            h1p_close_conn(lp, slot);
            return 0;
        }
        uint32_t chunk = (uint32_t)(room > 65536 ? 65536 : room);
        uint32_t need = c->rx_len + chunk;
        if (c->rx_cap < need) {
            uint8_t *nb = (uint8_t *)realloc(c->rx_buf, (size_t)need);
            if (!nb) {
                h1p_close_conn(lp, slot);
                return 0;
            }
            c->rx_buf = nb;
            c->rx_cap = need;
        }
        int rn = (int)recv(c->fd, (char *)(c->rx_buf + c->rx_len), (int)chunk, 0);
        if (rn == 0) {
            c->flags |= H1_F_CLOSE_AFTER_SEND;
            return -(int32_t)c->rx_len;
        }
        if (rn < 0 && !h1p_would_block()) {
            h1p_close_conn(lp, slot);
            return 0;
        }
        if (rn > 0) c->rx_len += (uint32_t)rn;
        return -(int32_t)c->rx_len;
    }
    if (c->rx_len > 0) memcpy(dst.data, c->rx_buf, (size_t)c->rx_len);
    int64_t avail = dst.len - (int64_t)c->rx_len;
    int n = (int)recv(c->fd, (char *)(dst.data + c->rx_len), (int)avail, 0);
    if (n == 0) {
        if (c->rx_len > 0) {
            int32_t pending = (int32_t)c->rx_len;
            c->rx_len = 0;
            c->flags |= H1_F_CLOSE_AFTER_SEND;
            return pending;
        }
        h1p_on_peer_eof(lp, slot);
        return 0;
    }
    if (n < 0) {
        if (h1p_would_block()) {
            int32_t pending = (int32_t)c->rx_len;
            c->rx_len = 0;
            return pending;
        }
        h1p_close_conn(lp, slot);
        return 0;
    }
    int32_t total = (int32_t)c->rx_len + n;
    c->rx_len = 0;
    return total;
}

int32_t wing_h1_loop_get_pending_rx(uint64_t handle, int32_t slot, h1_bytes_rw dst) {
    h1_ploop_t *lp = h1p_lookup(handle);
    if (!lp || !dst.data || slot < 0 || slot >= lp->conn_cap) return -1;
    h1_pconn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0 || c->rx_len == 0) return 0;
    if ((int64_t)c->rx_len > dst.len) return -(int32_t)c->rx_len;
    memcpy(dst.data, c->rx_buf, (size_t)c->rx_len);
    int32_t n = (int32_t)c->rx_len;
    c->rx_len = 0;
    return n;
}

#define H1_COMMIT_CLOSE (1 << 0)
#define H1_COMMIT_MORE (1 << 1)

int32_t wing_h1_loop_commit(uint64_t handle, int32_t slot, h1_bytes_ro rx_tail, h1_bytes_ro tx_data,
                            int32_t commit_flags) {
    h1_ploop_t *lp = h1p_lookup(handle);
    if (!lp || slot < 0 || slot >= lp->conn_cap || rx_tail.len < 0 || tx_data.len < 0) return -1;
    h1_pconn_t *c = &lp->conns[slot];
    if ((c->flags & H1_F_IN_USE) == 0) return 0;
    int should_close = (commit_flags & H1_COMMIT_CLOSE) != 0;
    int send_more = (!should_close && (commit_flags & H1_COMMIT_MORE) != 0);
    if (!send_more && (c->flags & H1_F_CLOSE_AFTER_SEND) != 0) should_close = 1;
    if (rx_tail.len < 0 || tx_data.len < 0 || rx_tail.len > lp->max_rx_bytes || tx_data.len > 0x3FFFFFFF) {
        h1p_close_conn(lp, slot);
        return -1;
    }
    if (!should_close && rx_tail.len > 0 && rx_tail.data != NULL) {
        if (c->rx_buf && rx_tail.data >= c->rx_buf && rx_tail.data < c->rx_buf + c->rx_cap) {
            size_t avail_tail = (size_t)((c->rx_buf + c->rx_cap) - rx_tail.data);
            if ((size_t)rx_tail.len > avail_tail) {
                h1p_close_conn(lp, slot);
                return -1;
            }
            memmove(c->rx_buf, rx_tail.data, (size_t)rx_tail.len);
            c->rx_len = (uint32_t)rx_tail.len;
        } else {
            c->rx_len = 0;
            if (h1p_append_buf(&c->rx_buf, &c->rx_len, &c->rx_cap, rx_tail.data, (uint32_t)rx_tail.len,
                               lp->max_rx_bytes) != 0) {
                h1p_close_conn(lp, slot);
                return -1;
            }
        }
    } else if (c->rx_buf) {
        free(c->rx_buf);
        c->rx_buf = NULL;
        c->rx_len = 0;
        c->rx_cap = 0;
    }
    if (tx_data.len > 0 && tx_data.data != NULL) {
        if (c->tx_len > c->tx_off) {
            if (h1p_append_buf(&c->tx_buf, &c->tx_len, &c->tx_cap, tx_data.data, (uint32_t)tx_data.len, 67108864) !=
                0) {
                h1p_close_conn(lp, slot);
                return -1;
            }
            if (should_close) c->flags |= H1_F_CLOSE_AFTER_SEND;
            return h1p_flush_tx(lp, slot);
        }
        int64_t off = 0;
        while (off < tx_data.len) {
            int64_t rem = tx_data.len - off;
            int chunk = rem > 0x3FFFFFFF ? 0x3FFFFFFF : (int)rem;
            int n = (int)send(c->fd, (const char *)(tx_data.data + off), chunk,
#ifdef _WIN32
                              0
#else
                              MSG_NOSIGNAL
#endif
            );
            if (n > 0) {
                off += (int64_t)n;
                continue;
            }
            if (n < 0 && h1p_would_block()) {
                if (h1p_append_buf(&c->tx_buf, &c->tx_len, &c->tx_cap, tx_data.data + off,
                                   (uint32_t)(tx_data.len - off), 67108864) != 0) {
                    h1p_close_conn(lp, slot);
                    return -1;
                }
                if (should_close) c->flags |= H1_F_CLOSE_AFTER_SEND;
                return 0;
            }
            h1p_close_conn(lp, slot);
            return -1;
        }
    }
    if (should_close) {
        if (c->tx_len > c->tx_off) {
            c->flags |= H1_F_CLOSE_AFTER_SEND;
        } else {
            h1p_close_conn(lp, slot);
        }
    }
    return 0;
}
