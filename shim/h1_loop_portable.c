// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Thin OS syscall glue for wing_h1 on Windows and macOS/BSD (poll/WSAPoll).
// Connection tables, buffers, LRU idle sweeps, and graceful drain live in h1/event_loop.goose.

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

typedef struct {
    const int64_t *data;
    int64_t len;
} h1_i64_ro;
#pragma pack(pop)

_Static_assert(sizeof(h1_bytes_ro) == sizeof(void *) + sizeof(int64_t), "h1_bytes_ro ABI mismatch");
_Static_assert(sizeof(h1_bytes_rw) == sizeof(void *) + sizeof(int64_t), "h1_bytes_rw ABI mismatch");
_Static_assert(sizeof(h1_i32_rw) == sizeof(void *) + sizeof(int64_t), "h1_i32_rw ABI mismatch");
_Static_assert(sizeof(h1_i64_ro) == sizeof(void *) + sizeof(int64_t), "h1_i64_ro ABI mismatch");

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
#define H1_EV_IN (1U << 0)
#define H1_EV_OUT (1U << 1)
#define H1_EV_ERR (1U << 2)
#define H1_EV_HUP (1U << 3)

static volatile sig_atomic_t g_h1p_stop = 0;
static volatile sig_atomic_t g_h1p_sig_init = 0;

static void h1p_on_stop(int sig) {
    (void)sig;
    g_h1p_stop = 1;
}

static int h1p_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINTR;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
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

static void h1p_set_cloexec(h1_sock_t s) {
#ifndef _WIN32
    int fl = fcntl(s, F_GETFD, 0);
    if (fl >= 0) (void)fcntl(s, F_SETFD, fl | FD_CLOEXEC);
#else
    (void)s;
#endif
}

static void h1p_set_nodelay(h1_sock_t s) {
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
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
    if (g_h1p_sig_init) return 0;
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
    return 0;
}

void wing_h1_loop_request_stop(void) { g_h1p_stop = 1; }
void wing_h1_loop_reset_stop(void) { g_h1p_stop = 0; }
int32_t wing_h1_loop_stop_requested(void) { return g_h1p_stop ? 1 : 0; }
int32_t wing_h1_loop_pin_cpu(int32_t cpu_id) {
    (void)cpu_id;
    return 0;
}

void wing_h1_loop_now(int64_t *out_rt_sec, int64_t *out_mono_ms) {
    if (out_rt_sec) *out_rt_sec = (int64_t)time(NULL);
    if (out_mono_ms) {
#ifdef _WIN32
        *out_mono_ms = (int64_t)GetTickCount64();
#else
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
            *out_mono_ms = (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
        } else {
            *out_mono_ms = 0;
        }
#endif
    }
}

int64_t wing_h1_loop_bind_listener(h1_bytes_ro host, uint16_t port, int32_t backlog, int32_t reuse_port) {
    (void)wing_h1_loop_install_signals();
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
    if (h1p_set_nonblock(s) != 0 || bind(s, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s, (int)backlog) != 0) {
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

void wing_h1_loop_close_listener(int64_t fd) {
    if (fd >= 0) h1_sock_close((h1_sock_t)fd);
}

int32_t wing_h1_loop_backend_available(int32_t backend) {
    return (backend == 0 || backend == H1_BACKEND_PORTABLE) ? 1 : 0;
}

int64_t wing_h1_loop_accept_nb(int64_t lis_fd, int32_t tcp_nodelay) {
    if (lis_fd < 0) return -1;
    h1_sock_t cfd = accept((h1_sock_t)lis_fd, NULL, NULL);
    if (cfd == H1_INVALID_SOCK) return -1;
    h1p_set_cloexec(cfd);
    if (h1p_set_nonblock(cfd) != 0) {
        h1_sock_close(cfd);
        return -1;
    }
    if (tcp_nodelay) h1p_set_nodelay(cfd);
    return (int64_t)cfd;
}

int32_t wing_h1_loop_recv_nb(int64_t fd, h1_bytes_rw dst) {
    if (fd < 0 || !dst.data || dst.len <= 0) return -1;
    int chunk = dst.len > 0x3FFFFFFF ? 0x3FFFFFFF : (int)dst.len;
    int n = (int)recv((h1_sock_t)fd, (char *)dst.data, chunk, 0);
    if (n >= 0) return n;
    return h1p_would_block() ? -2 : -1;
}

int32_t wing_h1_loop_send_nb(int64_t fd, h1_bytes_ro src, int32_t send_more) {
    (void)send_more;
    if (fd < 0 || !src.data || src.len <= 0) return -1;
    int chunk = src.len > 0x3FFFFFFF ? 0x3FFFFFFF : (int)src.len;
    int n = (int)send((h1_sock_t)fd, (const char *)src.data, chunk,
#ifdef _WIN32
                      0
#else
                      MSG_NOSIGNAL
#endif
    );
    if (n > 0) return n;
    return (n < 0 && h1p_would_block()) ? -2 : -1;
}

int32_t wing_h1_loop_poll_fds(h1_i64_ro fds, h1_bytes_rw ev_io, int32_t nfds, int32_t timeout_ms) {
    if (nfds <= 0 || !fds.data || !ev_io.data || fds.len < nfds || ev_io.len < nfds) return 0;
    h1_pollfd_t stack_pfds[256];
    h1_pollfd_t *pfds = stack_pfds;
    if (nfds > 256) {
        pfds = (h1_pollfd_t *)malloc((size_t)nfds * sizeof(h1_pollfd_t));
        if (!pfds) return -1;
    }
    for (int32_t i = 0; i < nfds; i++) {
        uint8_t m = ev_io.data[i];
        short ev = 0;
        if (m & H1_EV_IN) ev |= POLLIN;
        if (m & H1_EV_OUT) ev |= POLLOUT;
        pfds[i].fd = (h1_sock_t)fds.data[i];
        pfds[i].events = ev;
        pfds[i].revents = 0;
    }
    int pr = h1_poll_fn(pfds, (unsigned long)nfds, timeout_ms);
    if (pr <= 0) {
        if (pfds != stack_pfds) free(pfds);
        return 0;
    }
    for (int32_t i = 0; i < nfds; i++) {
        short re = pfds[i].revents;
        uint8_t out = 0;
        if (re & POLLIN) out |= H1_EV_IN;
        if (re & POLLOUT) out |= H1_EV_OUT;
        if (re & (POLLERR | POLLNVAL)) out |= H1_EV_ERR;
        if (re & POLLHUP) out |= H1_EV_HUP;
        ev_io.data[i] = out;
    }
    if (pfds != stack_pfds) free(pfds);
    return pr;
}

// Linux-only epoll and io_uring stubs (unused on Windows/macOS).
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
