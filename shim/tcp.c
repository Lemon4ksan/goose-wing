// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Cross-Platform TCP Socket C Shim for goose-wing.
// Zero-allocation, high-performance synchronous & non-blocking socket operations
// conforming exactly to Goose slice binary layout.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define WIN32_LEAN_AND_MEAN
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include "handle_table.h"

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <afunix.h>
#include <windows.h>
#include <signal.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#elif defined(__wasm__)
#include <unistd.h>
#include <errno.h>
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
#define closesocket(s) close(s)
#define MSG_NOSIGNAL 0
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <poll.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <signal.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#if defined(__linux__)
#ifndef MSG_WAITFORONE
#define MSG_WAITFORONE 0x10000
#endif
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef IP6T_SO_ORIGINAL_DST
#define IP6T_SO_ORIGINAL_DST 80
#endif
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif
#ifndef IP_FREEBIND
#define IP_FREEBIND 15
#endif
#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif
#ifndef IP_BIND_ADDRESS_NO_PORT
#define IP_BIND_ADDRESS_NO_PORT 24
#endif
#ifndef IP_LOCAL_PORT_RANGE
#define IP_LOCAL_PORT_RANGE 51
#endif
#ifndef TCP_WINDOW_CLAMP
#define TCP_WINDOW_CLAMP 10
#endif
#ifndef TCP_NOTSENT_LOWAT
#define TCP_NOTSENT_LOWAT 25
#endif
#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#ifndef SPLICE_F_MOVE
#define SPLICE_F_MOVE 1
#endif
#ifndef SPLICE_F_NONBLOCK
#define SPLICE_F_NONBLOCK 2
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#endif
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
#define closesocket(s) close(s)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#pragma pack(push, 1)
typedef struct {
    const uint8_t *data;
    int64_t len;
} wing_bytes_ro;
typedef struct {
    uint8_t *data;
    int64_t len;
} wing_bytes_rw;
typedef struct {
    int64_t *data;
    int64_t len;
} wing_slice_i64;
typedef struct {
    uint64_t *data;
    int64_t len;
} wing_slice_u64;
typedef struct {
    uint32_t *data;
    int64_t len;
} wing_slice_u32;
typedef struct {
    int32_t *data;
    int64_t len;
} wing_slice_i32;
typedef struct {
    uint16_t *data;
    int64_t len;
} wing_slice_u16;
typedef struct {
    const int32_t *data;
    int64_t len;
} wing_slice_i32_ro;
typedef struct {
    const uint32_t *data;
    int64_t len;
} wing_slice_u32_ro;
typedef struct {
    const uint16_t *data;
    int64_t len;
} wing_slice_u16_ro;
#pragma pack(pop)

#ifdef __wasm__
static volatile int g_wing_stop_requested = 0;
static volatile int g_wing_reload_requested = 0;
#else
static volatile sig_atomic_t g_wing_stop_requested = 0;
static volatile sig_atomic_t g_wing_reload_requested = 0;
static volatile sig_atomic_t g_wing_signals_installed = 0;
#endif

// Helper to copy a slice into a null-terminated stack string buffer.
// Rejects negative lengths, truncation, and embedded NUL bytes.
static int slice_to_cstr(wing_bytes_ro s, char *out, size_t max_out) {
    if (max_out == 0) return -1;
    out[0] = '\0';
    if (s.len < 0) return -1;
    if (s.len == 0) return 0;
    if (s.data == NULL || (uint64_t)s.len >= (uint64_t)max_out) return -1;
    if (memchr(s.data, '\0', (size_t)s.len) != NULL) return -1;
    memcpy(out, s.data, (size_t)s.len);
    out[s.len] = '\0';
    return 0;
}

#ifdef _WIN32
static inline int wing_clamp_win_len(int64_t len) {
    if (len <= 0) return 0;
    return len > (int64_t)INT_MAX ? INT_MAX : (int)len;
}

static inline ULONG wing_clamp_win_ulong(int64_t len, ULONG max_len) {
    if (len <= 0) return 0;
    return len > (int64_t)max_len ? max_len : (ULONG)len;
}
#elif !defined(__wasm__)
// Avoid returning POSIX fd 0 (stdin), which callers treat as the "no fd / timeout" sentinel.
static int wing_avoid_fd_zero(int fd) {
    if (fd != 0) return fd;
#ifdef F_DUPFD_CLOEXEC
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
#else
    int dup_fd = fcntl(fd, F_DUPFD, 3);
    if (dup_fd >= 0) {
        int fl = fcntl(dup_fd, F_GETFD, 0);
        if (fl >= 0) (void)fcntl(dup_fd, F_SETFD, fl | FD_CLOEXEC);
    }
#endif
    if (dup_fd >= 0) {
        close(fd);
        return dup_fd;
    }
    close(fd);
    return -1;
}
#endif

static void wing_strip_brackets(char *s) {
    size_t len = strlen(s);
    if (len >= 2 && s[0] == '[' && s[len - 1] == ']') {
        memmove(s, s + 1, len - 2);
        s[len - 2] = '\0';
    }
}

#if defined(__wasm__)

// Minimal WebAssembly linker stubs: virtual socket loopback and epoll live in
// pure Goose (`net/wasm_loopback_internal.goose` dispatched by `net/tcp.goose`).
int32_t wing_tcp_init(void) { return 0; }
void wing_tcp_cleanup(void) {}
int64_t wing_tcp_listen(wing_bytes_ro host, uint16_t port, int32_t backlog) {
    (void)host;
    (void)port;
    (void)backlog;
    return -38;
}
int64_t wing_tcp_listen_unix(wing_bytes_ro path, int32_t backlog) {
    (void)path;
    (void)backlog;
    return -38;
}
int64_t wing_tcp_connect_unix(wing_bytes_ro path) {
    (void)path;
    return -38;
}
int64_t wing_tcp_connect_begin(wing_bytes_ro host, uint16_t port, int32_t *out_state) {
    (void)host;
    (void)port;
    if (out_state) *out_state = -1;
    return -38;
}
int64_t wing_tcp_connect_unix_begin(wing_bytes_ro path, int32_t *out_state) {
    (void)path;
    if (out_state) *out_state = -1;
    return -38;
}
int32_t wing_tcp_connect_finish(int64_t sock_fd) {
    (void)sock_fd;
    return -38;
}
int32_t wing_tcp_connect_poll(int64_t sock_fd) {
    (void)sock_fd;
    return -38;
}
int64_t wing_adopt_socket(int64_t raw_fd) { return raw_fd > 0 ? raw_fd : -1; }
uint16_t wing_tcp_getsockname_port(int64_t sock_fd) {
    (void)sock_fd;
    return 0;
}
int32_t wing_tcp_get_peer_ip(int64_t sock_fd, wing_bytes_rw out_ip) {
    (void)sock_fd;
    (void)out_ip;
    return -38;
}
int64_t wing_tcp_accept(int64_t listener_fd, uint32_t timeout_ms) {
    (void)listener_fd;
    (void)timeout_ms;
    return -38;
}
int64_t wing_tcp_accept_nonblocking(int64_t listener_fd) {
    (void)listener_fd;
    return -38;
}
int64_t wing_tcp_connect_ex(wing_bytes_ro host, uint16_t port, uint32_t timeout_ms, int32_t ip_family,
                            wing_bytes_ro local_bind_addr) {
    (void)host;
    (void)port;
    (void)timeout_ms;
    (void)ip_family;
    (void)local_bind_addr;
    return -38;
}
int32_t wing_net_resolve_host(wing_bytes_ro host, int32_t ip_family, wing_bytes_rw out_buf) {
    (void)host;
    (void)ip_family;
    (void)out_buf;
    return -38;
}
int64_t wing_tcp_connect_ip(wing_bytes_ro ip, uint16_t port, uint32_t timeout_ms, int32_t ip_family,
                            wing_bytes_ro local_bind_addr) {
    (void)ip;
    (void)port;
    (void)timeout_ms;
    (void)ip_family;
    (void)local_bind_addr;
    return -38;
}
int32_t wing_tcp_send(int64_t sock_fd, wing_bytes_ro data) {
    (void)sock_fd;
    (void)data;
    return -38;
}
int32_t wing_tcp_send2(int64_t sock_fd, wing_bytes_ro hdr, wing_bytes_ro payload) {
    (void)sock_fd;
    (void)hdr;
    (void)payload;
    return -38;
}
int32_t wing_tcp_recv(int64_t sock_fd, wing_bytes_rw buf, uint32_t timeout_ms) {
    (void)sock_fd;
    (void)buf;
    (void)timeout_ms;
    return -38;
}
void wing_tcp_close(int64_t sock_fd) { (void)sock_fd; }
int32_t wing_tcp_shutdown(int64_t sock_fd, int32_t how) {
    (void)sock_fd;
    (void)how;
    return 0;
}
int32_t wing_tcp_set_linger(int64_t sock_fd, int32_t onoff, int32_t linger_sec) {
    (void)sock_fd;
    (void)onoff;
    (void)linger_sec;
    return 0;
}
int32_t wing_tcp_set_nodelay(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_tcp_set_reuseaddr(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_tcp_set_reuseport(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_tcp_set_defer_accept(int64_t sock_fd, int32_t timeout_sec) {
    (void)sock_fd;
    (void)timeout_sec;
    return 0;
}
int32_t wing_tcp_set_user_timeout(int64_t sock_fd, uint32_t timeout_ms) {
    (void)sock_fd;
    (void)timeout_ms;
    return 0;
}
int32_t wing_tcp_set_keepalive_params(int64_t sock_fd, int32_t idle_sec, int32_t intvl_sec, int32_t cnt) {
    (void)sock_fd;
    (void)idle_sec;
    (void)intvl_sec;
    (void)cnt;
    return 0;
}
int32_t wing_tcp_set_syn_retries(int64_t sock_fd, int32_t count) {
    (void)sock_fd;
    (void)count;
    return 0;
}
int32_t wing_tcp_set_fastopen(int64_t sock_fd, int32_t qlen) {
    (void)sock_fd;
    (void)qlen;
    return 0;
}
int32_t wing_tcp_send_fastopen(int64_t sock_fd, wing_bytes_ro data) {
    (void)sock_fd;
    (void)data;
    return -38;
}
int32_t wing_tcp_send_fastopen_to(int64_t sock_fd, wing_bytes_ro host, uint16_t port, wing_bytes_ro data) {
    (void)sock_fd;
    (void)host;
    (void)port;
    (void)data;
    return -38;
}
int32_t wing_tcp_set_tos(int64_t sock_fd, int32_t tos) {
    (void)sock_fd;
    (void)tos;
    return 0;
}
int32_t wing_tcp_set_tclass(int64_t sock_fd, int32_t tclass) {
    (void)sock_fd;
    (void)tclass;
    return 0;
}
int64_t wing_tcp_get_notsent_bytes(int64_t sock_fd) {
    (void)sock_fd;
    return 0;
}
int64_t wing_tcp_get_readable_bytes(int64_t sock_fd) {
    (void)sock_fd;
    return 0;
}
int32_t wing_tcp_set_nonblocking(int64_t sock_fd, int32_t nonblocking) {
    (void)sock_fd;
    (void)nonblocking;
    return 0;
}
int32_t wing_tcp_set_quickack(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_tcp_set_cork(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int64_t wing_online_cpu_count(void) { return 1; }
int32_t wing_set_cpu_affinity(int64_t cpu_id) {
    (void)cpu_id;
    return 0;
}
int32_t wing_tcp_set_incoming_cpu(int64_t sock_fd, int64_t cpu_id) {
    (void)sock_fd;
    (void)cpu_id;
    return 0;
}
int64_t wing_epoll_create(void) { return -38; }
int32_t wing_epoll_add(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    (void)epfd;
    (void)sock_fd;
    (void)events;
    (void)udata;
    return -38;
}
int32_t wing_epoll_mod(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    (void)epfd;
    (void)sock_fd;
    (void)events;
    (void)udata;
    return -38;
}
int32_t wing_epoll_del(int64_t epfd, int64_t sock_fd) {
    (void)epfd;
    (void)sock_fd;
    return -38;
}
int32_t wing_epoll_wait(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata, int32_t timeout_ms) {
    (void)epfd;
    (void)out_fds;
    (void)out_udata;
    (void)timeout_ms;
    return 0;
}
int32_t wing_epoll_wait_events(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                               wing_slice_u32 out_events, int32_t timeout_ms) {
    (void)epfd;
    (void)out_fds;
    (void)out_udata;
    (void)out_events;
    (void)timeout_ms;
    return 0;
}
void wing_epoll_close(int64_t epfd) { (void)epfd; }
int64_t wing_udp_bind(wing_bytes_ro host, uint16_t port) {
    (void)host;
    (void)port;
    return -38;
}
int32_t wing_udp_sendto(int64_t sock_fd, wing_bytes_ro data, wing_bytes_ro host, uint16_t port) {
    (void)sock_fd;
    (void)data;
    (void)host;
    (void)port;
    return -38;
}
int32_t wing_udp_recvfrom(int64_t sock_fd, wing_bytes_rw buf, uint32_t timeout_ms, uint32_t *peer_ip4,
                          uint16_t *peer_port) {
    (void)sock_fd;
    (void)buf;
    (void)timeout_ms;
    (void)peer_ip4;
    (void)peer_port;
    return -38;
}
int32_t wing_udp_sendto_ip4(int64_t sock_fd, wing_bytes_ro data, uint32_t peer_ip4, uint16_t peer_port) {
    (void)sock_fd;
    (void)data;
    (void)peer_ip4;
    (void)peer_port;
    return -38;
}
int32_t wing_udp_set_ecn(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return -38;
}
int32_t wing_udp_set_pktinfo(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return -38;
}
int32_t wing_udp_set_gso(int64_t sock_fd, int32_t segment_size) {
    (void)sock_fd;
    (void)segment_size;
    return -38;
}
int32_t wing_udp_set_gro(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return -38;
}
int32_t wing_udp_recvfrom_meta(int64_t sock_fd, wing_bytes_rw out_buf, wing_bytes_rw out_peer_ip,
                               int32_t *out_peer_ip_len, uint16_t *out_peer_port, int32_t *out_ecn,
                               wing_bytes_rw out_local_ip, int32_t *out_local_ip_len) {
    (void)sock_fd;
    (void)out_buf;
    (void)out_peer_ip;
    if (out_peer_ip_len) *out_peer_ip_len = 0;
    if (out_peer_port) *out_peer_port = 0;
    if (out_ecn) *out_ecn = 0;
    (void)out_local_ip;
    if (out_local_ip_len) *out_local_ip_len = 0;
    return -38;
}
int32_t wing_udp_sendmmsg(int64_t sock_fd, wing_bytes_ro payloads, wing_slice_i32_ro lengths, wing_slice_u32_ro ips,
                          wing_slice_u16_ro ports, int32_t count) {
    (void)sock_fd;
    (void)payloads;
    (void)lengths;
    (void)ips;
    (void)ports;
    (void)count;
    return -38;
}
int32_t wing_udp_recvmmsg(int64_t sock_fd, wing_bytes_rw payloads, wing_slice_i32 lengths, wing_slice_u32 ips,
                          wing_slice_u16 ports, int32_t max_count, uint32_t timeout_ms) {
    (void)sock_fd;
    (void)payloads;
    (void)lengths;
    (void)ips;
    (void)ports;
    (void)max_count;
    (void)timeout_ms;
    return -38;
}
int64_t wing_tcp_listen_dual(wing_bytes_ro host, uint16_t port, int32_t backlog, int32_t flags) {
    (void)host;
    (void)port;
    (void)backlog;
    (void)flags;
    return -38;
}
int64_t wing_tcp_accept_info(int64_t listener_fd, int32_t mode_flags, wing_bytes_rw out_peer_ip,
                             int32_t *out_peer_ip_len, uint16_t *out_peer_port, wing_bytes_rw out_dst_ip,
                             int32_t *out_dst_ip_len, uint16_t *out_dst_port) {
    (void)listener_fd;
    (void)mode_flags;
    (void)out_peer_ip;
    (void)out_peer_ip_len;
    (void)out_peer_port;
    (void)out_dst_ip;
    (void)out_dst_ip_len;
    (void)out_dst_port;
    return -38;
}
int64_t wing_tcp_connect_opts_begin(wing_bytes_ro src_ip, wing_bytes_ro dst_ip, uint16_t dst_port, uint32_t so_mark,
                                    int32_t ttl, int32_t mss, int32_t rcvbuf, int32_t tcp_nodelay, int32_t ka_idle,
                                    int32_t ka_intvl, int32_t ka_cnt, uint32_t user_timeout_ms, int32_t *out_state,
                                    int32_t *out_err) {
    (void)src_ip;
    (void)dst_ip;
    (void)dst_port;
    (void)so_mark;
    (void)ttl;
    (void)mss;
    (void)rcvbuf;
    (void)tcp_nodelay;
    (void)ka_idle;
    (void)ka_intvl;
    (void)ka_cnt;
    (void)user_timeout_ms;
    if (out_state) *out_state = -1;
    if (out_err) *out_err = -1;
    return -38;
}
int32_t wing_tcp_connect_status(int64_t sock_fd) {
    (void)sock_fd;
    return -38;
}
int32_t wing_tcp_recv_peek(int64_t sock_fd, wing_bytes_rw dst) {
    (void)sock_fd;
    (void)dst;
    return -38;
}
int32_t wing_tcp_set_ttl(int64_t sock_fd, int32_t ttl, int32_t is_ipv6) {
    (void)sock_fd;
    (void)ttl;
    (void)is_ipv6;
    return 0;
}
int32_t wing_tcp_set_mss(int64_t sock_fd, int32_t mss) {
    (void)sock_fd;
    (void)mss;
    return 0;
}
int32_t wing_tcp_set_rcvbuf(int64_t sock_fd, int32_t bytes) {
    (void)sock_fd;
    (void)bytes;
    return 0;
}
int32_t wing_tcp_set_sndbuf(int64_t sock_fd, int32_t bytes) {
    (void)sock_fd;
    (void)bytes;
    return 0;
}
int32_t wing_tcp_set_ipv6_only(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_tcp_set_skip_iocp_on_success(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return 0;
}
int32_t wing_pipe_create(int64_t *out_read_fd, int64_t *out_write_fd) {
    if (out_read_fd) *out_read_fd = -1;
    if (out_write_fd) *out_write_fd = -1;
    return -1;
}
void wing_pipe_close(int64_t read_fd, int64_t write_fd) {
    (void)read_fd;
    (void)write_fd;
}
int64_t wing_tcp_splice_chunk(int64_t src_fd, int64_t dst_fd, int64_t pipe_r, int64_t pipe_w, int64_t max_bytes,
                              int64_t *in_pipe_bytes) {
    (void)src_fd;
    (void)dst_fd;
    (void)pipe_r;
    (void)pipe_w;
    (void)max_bytes;
    (void)in_pipe_bytes;
    return -1;
}
int32_t wing_net_get_local_ips(wing_bytes_rw out_buf) {
    const char *ips = "127.0.0.1\n::1\n";
    int64_t n = 14;
    if (!out_buf.data || out_buf.len < n) return -1;
    memcpy(out_buf.data, ips, (size_t)n);
    return (int32_t)n;
}
int64_t wing_udp_open_dual(wing_bytes_ro bind_ip, uint16_t bind_port, int32_t flags) {
    (void)bind_ip;
    (void)bind_port;
    (void)flags;
    return -38;
}
int32_t wing_udp_sendto_dual(int64_t sock_fd, wing_bytes_ro data, wing_bytes_ro dst_ip, uint16_t dst_port) {
    (void)sock_fd;
    (void)data;
    (void)dst_ip;
    (void)dst_port;
    return -38;
}
int32_t wing_udp_recvfrom_dual(int64_t sock_fd, wing_bytes_rw out_buf, wing_bytes_rw out_peer_ip,
                               int32_t *out_peer_ip_len, uint16_t *out_peer_port) {
    (void)sock_fd;
    (void)out_buf;
    (void)out_peer_ip;
    (void)out_peer_ip_len;
    (void)out_peer_port;
    return -38;
}
int32_t wing_fs_disk_usage_percent(wing_bytes_ro path) {
    (void)path;
    return -1;
}
int64_t wing_fs_file_mtime(wing_bytes_ro path) {
    (void)path;
    return -1;
}
uint16_t wing_tcp_get_peer_port(int64_t sock_fd) {
    (void)sock_fd;
    return 0;
}
int32_t wing_tcp_last_error(void) { return 0; }
void wing_net_pool_lock(void) {}
void wing_net_pool_unlock(void) {}
int32_t wing_nofile_limits(int64_t *out_soft, int64_t *out_hard) {
    if (out_soft) *out_soft = 0;
    if (out_hard) *out_hard = 0;
    return -38;
}
int64_t wing_fdtable_reserve(int32_t prealloc_fds, int64_t raise_nofile_max) {
    (void)prealloc_fds;
    (void)raise_nofile_max;
    return 0;
}
int32_t wing_tcp_send_once(int64_t sock_fd, wing_bytes_ro data) {
    (void)sock_fd;
    (void)data;
    return -38;
}
int32_t wing_pipe_create_sized(int64_t *out_read_fd, int64_t *out_write_fd, int32_t size_bytes) {
    if (out_read_fd) *out_read_fd = -1;
    if (out_write_fd) *out_write_fd = -1;
    (void)size_bytes;
    return -38;
}
int32_t wing_tcp_splice_burst(int64_t src_fd, int64_t dst_fd, int64_t pipe_r, int64_t pipe_w, int64_t max_bytes,
                              wing_bytes_rw spill_dst, int64_t *out_moved, int64_t *out_spilled) {
    (void)src_fd;
    (void)dst_fd;
    (void)pipe_r;
    (void)pipe_w;
    (void)max_bytes;
    (void)spill_dst;
    if (out_moved) *out_moved = 0;
    if (out_spilled) *out_spilled = 0;
    return -38;
}
int64_t wing_tcp_connect_opts_begin_ex(wing_bytes_ro src_ip, wing_bytes_ro dst_ip, uint16_t dst_port, uint32_t so_mark,
                                       int32_t ttl, int32_t mss, int32_t rcvbuf, int32_t window_clamp,
                                       uint32_t notsent_lowat, uint16_t local_port_lo, uint16_t local_port_hi,
                                       int32_t tcp_nodelay, int32_t ka_idle, int32_t ka_intvl, int32_t ka_cnt,
                                       uint32_t user_timeout_ms, int32_t *out_state, int32_t *out_err) {
    (void)src_ip;
    (void)dst_ip;
    (void)dst_port;
    (void)so_mark;
    (void)ttl;
    (void)mss;
    (void)rcvbuf;
    (void)window_clamp;
    (void)notsent_lowat;
    (void)local_port_lo;
    (void)local_port_hi;
    (void)tcp_nodelay;
    (void)ka_idle;
    (void)ka_intvl;
    (void)ka_cnt;
    (void)user_timeout_ms;
    if (out_state) *out_state = -1;
    if (out_err) *out_err = -1;
    return -38;
}
int64_t wing_tcp_connect_bin(wing_bytes_ro src_ip16, uint8_t src_family, wing_bytes_ro dst_ip16, uint8_t dst_family,
                             uint16_t dst_port, uint32_t so_mark, int32_t ttl, int32_t mss, int32_t rcvbuf,
                             int32_t window_clamp, uint32_t notsent_lowat, uint16_t local_port_lo,
                             uint16_t local_port_hi, int32_t tcp_nodelay, int32_t ka_idle, int32_t ka_intvl,
                             int32_t ka_cnt, uint32_t user_timeout_ms, int32_t *out_state, int32_t *out_err) {
    (void)src_ip16;
    (void)src_family;
    (void)dst_ip16;
    (void)dst_family;
    (void)dst_port;
    (void)so_mark;
    (void)ttl;
    (void)mss;
    (void)rcvbuf;
    (void)window_clamp;
    (void)notsent_lowat;
    (void)local_port_lo;
    (void)local_port_hi;
    (void)tcp_nodelay;
    (void)ka_idle;
    (void)ka_intvl;
    (void)ka_cnt;
    (void)user_timeout_ms;
    if (out_state) *out_state = -1;
    if (out_err) *out_err = -1;
    return -38;
}
int64_t wing_tcp_accept_bin(int64_t listener_fd, int32_t need_dst, wing_bytes_rw out_peer_ip16,
                            uint8_t *out_peer_family, uint16_t *out_peer_port, wing_bytes_rw out_dst_ip16,
                            uint8_t *out_dst_family, uint16_t *out_dst_port) {
    (void)listener_fd;
    (void)need_dst;
    (void)out_peer_ip16;
    if (out_peer_family) *out_peer_family = 0;
    if (out_peer_port) *out_peer_port = 0;
    (void)out_dst_ip16;
    if (out_dst_family) *out_dst_family = 0;
    if (out_dst_port) *out_dst_port = 0;
    return -38;
}
int32_t wing_tcp_accept_batch_bin(int64_t listener_fd, int32_t need_dst, wing_slice_i64 out_fds,
                                  wing_bytes_rw out_peer_ips, wing_bytes_rw out_peer_fams,
                                  wing_slice_u16 out_peer_ports, wing_bytes_rw out_dst_ips, wing_bytes_rw out_dst_fams,
                                  wing_slice_u16 out_dst_ports, int32_t *out_stop_rc) {
    (void)listener_fd;
    (void)need_dst;
    (void)out_fds;
    (void)out_peer_ips;
    (void)out_peer_fams;
    (void)out_peer_ports;
    (void)out_dst_ips;
    (void)out_dst_fams;
    (void)out_dst_ports;
    if (out_stop_rc) *out_stop_rc = -2;
    return 0;
}
int32_t wing_tcp_getsockname_bin(int64_t sock_fd, wing_bytes_rw out_ip16, uint8_t *out_family, uint16_t *out_port) {
    (void)sock_fd;
    (void)out_ip16;
    if (out_family) *out_family = 0;
    if (out_port) *out_port = 0;
    return -38;
}
int32_t wing_tcp_getpeername_bin(int64_t sock_fd, wing_bytes_rw out_ip16, uint8_t *out_family, uint16_t *out_port) {
    (void)sock_fd;
    (void)out_ip16;
    if (out_family) *out_family = 0;
    if (out_port) *out_port = 0;
    return -38;
}
int32_t wing_udp_sendmmsg_dual(int64_t sock_fd, wing_bytes_ro payloads, wing_slice_i32_ro offsets,
                               wing_slice_i32_ro lengths, wing_bytes_ro ips_flat, wing_bytes_ro families,
                               wing_slice_u16_ro ports, wing_slice_u16_ro gso_sizes, int32_t count) {
    (void)sock_fd;
    (void)payloads;
    (void)offsets;
    (void)lengths;
    (void)ips_flat;
    (void)families;
    (void)ports;
    (void)gso_sizes;
    (void)count;
    return -38;
}
int32_t wing_udp_recvmmsg_dual(int64_t sock_fd, wing_bytes_rw payloads, int32_t stride, wing_slice_i32 out_lengths,
                               wing_bytes_rw out_ips_flat, wing_bytes_rw out_families, wing_slice_u16 out_ports,
                               wing_slice_u16 out_gro_sizes, wing_slice_u32 out_flags, int32_t max_count,
                               uint32_t timeout_ms) {
    (void)sock_fd;
    (void)payloads;
    (void)stride;
    (void)out_lengths;
    (void)out_ips_flat;
    (void)out_families;
    (void)out_ports;
    (void)out_gro_sizes;
    (void)out_flags;
    (void)max_count;
    (void)timeout_ms;
    return -38;
}
int32_t wing_udp_set_gro_batch(int64_t sock_fd, int32_t enable) {
    (void)sock_fd;
    (void)enable;
    return -38;
}
int64_t wing_unix_seq_listen(wing_bytes_ro path, int32_t backlog) {
    (void)path;
    (void)backlog;
    return -38;
}
int64_t wing_unix_seq_accept_nb(int64_t lfd, uint32_t *out_peer_uid) {
    (void)lfd;
    if (out_peer_uid) *out_peer_uid = UINT32_MAX;
    return -38;
}
int64_t wing_unix_seq_connect(wing_bytes_ro path) {
    (void)path;
    return -38;
}
int32_t wing_scm_send_fds(int64_t ufd, wing_bytes_ro meta, wing_slice_i32_ro fds) {
    (void)ufd;
    (void)meta;
    (void)fds;
    return -38;
}
int32_t wing_scm_recv_fds(int64_t ufd, wing_bytes_rw out_meta, wing_slice_i32 out_fds, int32_t *out_fd_count) {
    (void)ufd;
    (void)out_meta;
    (void)out_fds;
    if (out_fd_count) *out_fd_count = 0;
    return -38;
}

#else

// Waits for read (want_write == 0) or write (want_write != 0) readiness up to timeout_ms.
// Uses poll(2) on POSIX to avoid FD_SETSIZE (1024) stack overflow UB at high connection counts.
// Returns 1 if ready, 0 on timeout, or -1 on error (including Winsock exceptfds connect error).
static int wing_wait_fd(SOCKET s, int want_write, uint32_t timeout_ms) {
#ifdef _WIN32
    fd_set rw_fds;
    FD_ZERO(&rw_fds);
    FD_SET(s, &rw_fds);
    fd_set except_fds;
    FD_ZERO(&except_fds);
    if (want_write) FD_SET(s, &except_fds);

    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);

    int sel = select((int)(s + 1), want_write ? NULL : &rw_fds, want_write ? &rw_fds : NULL,
                     want_write ? &except_fds : NULL, &tv);
    if (sel <= 0) return sel;
    if (want_write && FD_ISSET(s, &except_fds)) return -1;
    return 1;
#else
    struct pollfd pfd;
    pfd.fd = (int)s;
    pfd.events = (short)(want_write ? POLLOUT : POLLIN);
    pfd.revents = 0;
    int ms = timeout_ms > 2147483647U ? 2147483647 : (int)timeout_ms;
    int pr = 0;
    do {
        pr = poll(&pfd, 1, ms);
    } while (pr < 0 && errno == EINTR);
    if (pr <= 0) return pr;
    if (want_write && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLOUT) == 0) {
        return -1;
    }
    return 1;
#endif
}

#if !defined(_WIN32) && !defined(__wasm__)
static pthread_once_t g_wing_sigpipe_once = PTHREAD_ONCE_INIT;

static void wing_ignore_sigpipe_once(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGPIPE, &sa, NULL);
}
#endif

static void wing_set_nosigpipe(SOCKET s) {
#if !defined(_WIN32) && !defined(__wasm__) && defined(SO_NOSIGPIPE)
    int nosig = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#else
    (void)s;
#endif
}

static void wing_set_cloexec(SOCKET s) {
#ifdef _WIN32
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
#elif !defined(__wasm__)
    int fd_flags = fcntl((int)s, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)fcntl((int)s, F_SETFD, fd_flags | FD_CLOEXEC);
    }
#else
    (void)s;
#endif
}

// Initializes socket subsystem (WSAStartup on Windows, ignore SIGPIPE on POSIX).
int32_t wing_tcp_init(void) {
#ifdef _WIN32
    WSADATA wsa_data;
    return (int32_t)WSAStartup(MAKEWORD(2, 2), &wsa_data);
#else
    (void)pthread_once(&g_wing_sigpipe_once, wing_ignore_sigpipe_once);
    return 0;
#endif
}

// Cleans up socket subsystem (WSACleanup on Windows).
void wing_tcp_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

static int wing_setsockopt_int(SOCKET s, int level, int optname, int val) {
    return setsockopt(s, level, optname, (const char *)&val, sizeof(val));
}

int32_t wing_tcp_set_nonblocking(int64_t sock_fd, int32_t nonblocking);
static void wing_prepare_nonblocking_cloexec(SOCKET s);

// Forward declarations for helpers defined later in file.
static int wing_last_sock_err(void);
static int wing_parse_ip_sockaddr(const char *ip_str, uint16_t port, int force_family, struct sockaddr_storage *out_ss,
                                  int *out_family, int *out_len);
static int32_t wing_format_sockaddr_ip_port(const struct sockaddr_storage *ss, wing_bytes_rw out_ip,
                                            uint16_t *out_port);
static void wing_append_ip_line(wing_bytes_rw out_buf, int64_t *pos, const char *ip_str);

// Creates, binds, and listens on host:port.
int64_t wing_tcp_listen(wing_bytes_ro host, uint16_t port, int32_t backlog) {
    wing_tcp_init();

    char host_str[128];
    if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) return -1;
    wing_strip_brackets(host_str);

    int is_v6 = (strchr(host_str, ':') != NULL);
    const char *norm_ip = host_str;
    if (strcmp(host_str, "0.0.0.0") == 0)
        norm_ip = "";
    else if (strcmp(host_str, "localhost") == 0)
        norm_ip = "127.0.0.1";

    struct sockaddr_storage ss;
    int family = AF_INET;
    int addr_len = 0;
    if (wing_parse_ip_sockaddr(norm_ip, port, is_v6 ? AF_INET6 : AF_INET, &ss, &family, &addr_len) != 0) {
        return -1;
    }

    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);
#ifdef _WIN32
    // uSockets #263 / #101: SO_EXCLUSIVEADDRUSE on Windows prevents port hijacking (CWE-200).
    wing_setsockopt_int(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
#else
    wing_setsockopt_int(s, SOL_SOCKET, SO_REUSEADDR, 1);
#if defined(SO_REUSEPORT)
    wing_setsockopt_int(s, SOL_SOCKET, SO_REUSEPORT, 1);
#endif
#if defined(TCP_DEFER_ACCEPT)
    const char *def_env = getenv("WING_DEFER_ACCEPT");
    if (def_env && def_env[0] != '\0') {
        char *endptr = NULL;
        errno = 0;
        long def_val = strtol(def_env, &endptr, 10);
        if (errno == 0 && endptr != def_env && *endptr == '\0' && def_val > 0 && def_val <= INT_MAX) {
            wing_setsockopt_int(s, IPPROTO_TCP, TCP_DEFER_ACCEPT, (int)def_val);
        }
    }
#endif
#endif

    if (is_v6) {
        int v6only = (strcmp(host_str, "::") == 0) ? 0 : 1;
        if (wing_setsockopt_int(s, IPPROTO_IPV6, IPV6_V6ONLY, v6only) == SOCKET_ERROR) {
            closesocket(s);
            return -1;
        }
    }
#ifdef _WIN32
    if (bind(s, (struct sockaddr *)&ss, addr_len) == SOCKET_ERROR ||
#else
    if (bind(s, (struct sockaddr *)&ss, (socklen_t)addr_len) == SOCKET_ERROR ||
#endif
        listen(s, backlog > 0 ? backlog : 128) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
}

static int64_t wing_unix_connect_impl(wing_bytes_ro path, int nonblocking, int32_t *out_state) {
    if (out_state) *out_state = -1;
    wing_tcp_init();
    struct sockaddr_un addr;
    char path_str[108];
    if (path.data == NULL || path.len <= 0 || (size_t)path.len >= sizeof(addr.sun_path) ||
        slice_to_cstr(path, path_str, sizeof(path_str)) != 0 || path_str[0] == '\0') {
        return -1;
    }
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);
#ifdef _WIN32
    if (nonblocking) {
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
    }
#else
    if (nonblocking) {
        int flags = fcntl(s, F_GETFL, 0);
        if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
    }
#endif
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_str, strlen(path_str));

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        if (nonblocking) {
#ifdef _WIN32
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                if (out_state) *out_state = 1;
                return (int64_t)s;
            }
#else
            if (errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK) {
                if (out_state) *out_state = 1;
                return (int64_t)s;
            }
#endif
        }
        closesocket(s);
        return -1;
    }
    if (out_state) *out_state = 0;
    return (int64_t)s;
}

// Unix Domain Sockets (AF_UNIX) Listener (uWebSockets us_socket_context_listen_unix pattern).
int64_t wing_tcp_listen_unix(wing_bytes_ro path, int32_t backlog) {
    wing_tcp_init();
    struct sockaddr_un addr;
    char path_str[128];
    if (path.data == NULL || path.len <= 0 || (size_t)path.len >= sizeof(addr.sun_path) ||
        slice_to_cstr(path, path_str, sizeof(path_str)) != 0 || path_str[0] == '\0') {
        return -1;
    }
#ifdef _WIN32
    wchar_t wpath[128];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_str, -1, wpath, 128) > 0) {
        DeleteFileW(wpath);
    }
#else
    unlink(path_str);
#endif
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_str, (size_t)path.len);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(s, backlog > 0 ? backlog : 128) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
}

int64_t wing_tcp_connect_unix(wing_bytes_ro path) { return wing_unix_connect_impl(path, 0, NULL); }

int64_t wing_tcp_connect_unix_begin(wing_bytes_ro path, int32_t *out_state) {
    return wing_unix_connect_impl(path, 1, out_state);
}

// Adopts an externally accepted or inherited socket descriptor (uWebSockets us_adopt_accepted_socket pattern).
int64_t wing_adopt_socket(int64_t raw_fd) {
#ifdef _WIN32
    if (raw_fd <= 0) return -1;
#else
    if (raw_fd < 0) return -1;
#endif
    wing_tcp_init();
    SOCKET s = (SOCKET)raw_fd;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
    raw_fd = (int64_t)s;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);
    wing_tcp_set_nonblocking(raw_fd, 1);
    wing_setsockopt_int(s, IPPROTO_TCP, TCP_NODELAY, 1);
    wing_setsockopt_int(s, SOL_SOCKET, SO_KEEPALIVE, 1);
    return (int64_t)s;
}

// Retrieves the locally bound port for an IPv4 or IPv6 socket.
uint16_t wing_tcp_getsockname_port(int64_t sock_fd) {
#ifdef _WIN32
    if (sock_fd <= 0) return 0;
#else
    if (sock_fd < 0) return 0;
#endif
    struct sockaddr_storage ss;
#ifdef _WIN32
    int len = (int)sizeof(ss);
#else
    socklen_t len = (socklen_t)sizeof(ss);
#endif
    memset(&ss, 0, sizeof(ss));
    if (getsockname((SOCKET)sock_fd, (struct sockaddr *)&ss, &len) == SOCKET_ERROR) return 0;
    return (ss.ss_family == AF_INET6) ? ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port)
                                      : ntohs(((const struct sockaddr_in *)&ss)->sin_port);
}

int32_t wing_tcp_get_peer_ip(int64_t sock_fd, wing_bytes_rw out_ip) {
    if (out_ip.data == NULL || out_ip.len <= 0) return -1;
#ifdef _WIN32
    if (sock_fd <= 0) return -1;
#else
    if (sock_fd < 0 || sock_fd > (int64_t)INT_MAX) return -1;
#endif
    struct sockaddr_storage ss;
#ifdef _WIN32
    int len = (int)sizeof(ss);
#else
    socklen_t len = (socklen_t)sizeof(ss);
#endif
    memset(&ss, 0, sizeof(ss));
    if (getpeername((SOCKET)sock_fd, (struct sockaddr *)&ss, &len) == 0) {
        int32_t n = wing_format_sockaddr_ip_port(&ss, out_ip, NULL);
        if (n > 0) return n;
    }
    return -1;
}

uint16_t wing_tcp_get_peer_port(int64_t sock_fd) {
#ifdef _WIN32
    if (sock_fd <= 0) return 0;
#else
    if (sock_fd < 0) return 0;
#endif
    struct sockaddr_storage ss;
#ifdef _WIN32
    int len = (int)sizeof(ss);
#else
    socklen_t len = (socklen_t)sizeof(ss);
#endif
    memset(&ss, 0, sizeof(ss));
    if (getpeername((SOCKET)sock_fd, (struct sockaddr *)&ss, &len) != 0) return 0;
    return (ss.ss_family == AF_INET6) ? ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port)
                                      : ntohs(((const struct sockaddr_in *)&ss)->sin_port);
}

int32_t wing_tcp_last_error(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    if (e == 0) return 0;
    if (e == WSAEINTR) return 4;
    if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS) return 11;
    if (e == WSA_NOT_ENOUGH_MEMORY) return 12;
    if (e == WSAEACCES) return 13;
    if (e == WSAEINVAL || e == WSAEFAULT || e == WSAEBADF || e == WSAENOTSOCK || e == WSAEAFNOSUPPORT) return 22;
    if (e == WSAEMFILE) return 24;
    if (e == WSAENETUNREACH || e == WSAEHOSTUNREACH) return 101;
    if (e == WSAECONNABORTED) return 103;
    if (e == WSAECONNRESET || e == WSAESHUTDOWN || e == WSAENOTCONN) return 104;
    if (e == WSAENOBUFS) return 105;
    if (e == WSAETIMEDOUT) return 110;
    if (e == WSAECONNREFUSED) return 111;
    return e;
#else
    int e = errno;
    if (e == 0) return 0;
    if (e == EINTR) return 4;
    if (e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS) return 11;
    if (e == ENOMEM) return 12;
    if (e == EACCES || e == EPERM) return 13;
    if (e == EINVAL || e == EBADF || e == ENOTSOCK || e == EFAULT || e == EAFNOSUPPORT) return 22;
    if (e == EMFILE || e == ENFILE) return 24;
    if (e == EPIPE) return 32;
    if (e == ENETUNREACH || e == EHOSTUNREACH) return 101;
    if (e == ECONNABORTED) return 103;
    if (e == ECONNRESET || e == ESHUTDOWN || e == ENOTCONN) return 104;
    if (e == ENOBUFS) return 105;
    if (e == ETIMEDOUT) return 110;
    if (e == ECONNREFUSED) return 111;
    return e;
#endif
}

static void wing_close_preserve_errno(SOCKET s) {
#ifdef _WIN32
    int saved = WSAGetLastError();
    closesocket(s);
    WSASetLastError(saved);
#else
    int saved = errno;
    closesocket(s);
    errno = saved;
#endif
}

static int64_t wing_classify_accept_err(int err) {
#ifdef _WIN32
    if (err == WSAEWOULDBLOCK) return -1;
    if (err == WSAEMFILE || err == WSAENOBUFS || err == WSA_NOT_ENOUGH_MEMORY) return -3;
    if (err == WSAECONNABORTED || err == WSAEINTR) return -4;
    return -2;
#else
    if (err == EAGAIN || err == EWOULDBLOCK) return -1;
    if (err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM) return -3;
    if (err == ECONNABORTED || err == EINTR
#ifdef EPROTO
        || err == EPROTO
#endif
    ) {
        return -4;
    }
    return -2;
#endif
}

#ifdef _WIN32
static INIT_ONCE g_wing_net_pool_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_wing_net_pool_cs;
static BOOL CALLBACK wing_net_pool_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_wing_net_pool_cs);
    return TRUE;
}
void wing_net_pool_lock(void) {
    InitOnceExecuteOnce(&g_wing_net_pool_once, wing_net_pool_init_cb, NULL, NULL);
    EnterCriticalSection(&g_wing_net_pool_cs);
}
void wing_net_pool_unlock(void) {
    InitOnceExecuteOnce(&g_wing_net_pool_once, wing_net_pool_init_cb, NULL, NULL);
    LeaveCriticalSection(&g_wing_net_pool_cs);
}
#else
static pthread_once_t g_wing_net_pool_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_wing_net_pool_mtx;
static void wing_net_pool_init_cb(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_wing_net_pool_mtx, &attr);
    pthread_mutexattr_destroy(&attr);
}
void wing_net_pool_lock(void) {
    pthread_once(&g_wing_net_pool_once, wing_net_pool_init_cb);
    pthread_mutex_lock(&g_wing_net_pool_mtx);
}
void wing_net_pool_unlock(void) {
    pthread_once(&g_wing_net_pool_once, wing_net_pool_init_cb);
    pthread_mutex_unlock(&g_wing_net_pool_mtx);
}
#endif

// Accepts an incoming connection with an optional timeout in milliseconds.
int64_t wing_tcp_accept(int64_t listener_fd, uint32_t timeout_ms) {
#ifdef _WIN32
    if (listener_fd <= 0) return -1;
#else
    if (listener_fd < 0) return -1;
#endif
    SOCKET l = (SOCKET)listener_fd;

    if (timeout_ms > 0) {
        int sel = wing_wait_fd(l, 0, timeout_ms);
        if (sel <= 0) {
            return sel == 0 ? 0 : -1;
        }
    }

    struct sockaddr_storage client_addr;
#ifdef _WIN32
    int addr_len = (int)sizeof(client_addr);
#else
    socklen_t addr_len = (socklen_t)sizeof(client_addr);
#endif
    SOCKET client_sock = accept(l, (struct sockaddr *)&client_addr, &addr_len);
    if (client_sock == INVALID_SOCKET) {
        return -1;
    }
#if !defined(_WIN32)
    client_sock = wing_avoid_fd_zero(client_sock);
    if (client_sock == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(client_sock);
    wing_set_cloexec(client_sock);

    int nodelay = 1;
    setsockopt(client_sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
#if defined(__linux__) && defined(TCP_QUICKACK)
    setsockopt(client_sock, IPPROTO_TCP, TCP_QUICKACK, &nodelay, sizeof(nodelay));
#endif

    return (int64_t)client_sock;
}

// Resolves host (IPv4, IPv6, bracketed IPv6, "localhost", or DNS via getaddrinfo) into `ss`.
// `ip_family`: 0 = AF_UNSPEC, 1 = AF_INET, 2 = AF_INET6. Returns 0 on success, -1 on failure.
static int wing_resolve_tcp_host_family(wing_bytes_ro host, uint16_t port, int allow_empty_loopback, int32_t ip_family,
                                        struct sockaddr_storage *ss, int *out_family,
#ifdef _WIN32
                                        int *out_len
#else
                                        socklen_t *out_len
#endif
) {
    memset(ss, 0, sizeof(*ss));
    if (ip_family < 0 || ip_family > 2) return -1;
    int req_family = (ip_family == 1) ? AF_INET : ((ip_family == 2) ? AF_INET6 : AF_UNSPEC);

    char host_str[256];
    if (host.data == NULL || host.len <= 0) {
        if (!allow_empty_loopback) return -1;
        host_str[0] = '\0';
    } else if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) {
        return -1;
    }
    wing_strip_brackets(host_str);

    int plen = 0;
    const char *lit = (host_str[0] == '\0' || strcmp(host_str, "localhost") == 0)
                          ? ((req_family == AF_INET6) ? "::1" : "127.0.0.1")
                          : host_str;
    if (wing_parse_ip_sockaddr(lit, port, req_family, ss, out_family, &plen) == 0) {
        *out_len = plen;
        return 0;
    }
    struct addrinfo hints;
    struct addrinfo *res_info = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = req_family;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host_str, NULL, &hints, &res_info) != 0 || res_info == NULL) return -1;

    int ok = -1;
    for (struct addrinfo *ai = res_info; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET && req_family != AF_INET6 && ai->ai_addrlen <= sizeof(*ss)) {
            memcpy(ss, ai->ai_addr, ai->ai_addrlen);
            ((struct sockaddr_in *)ss)->sin_port = htons(port);
            *out_family = AF_INET;
            *out_len = (int)sizeof(struct sockaddr_in);
            ok = 0;
            break;
        }
        if (ai->ai_family == AF_INET6 && req_family != AF_INET && ai->ai_addrlen <= sizeof(*ss)) {
            memcpy(ss, ai->ai_addr, ai->ai_addrlen);
            ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
            *out_family = AF_INET6;
            *out_len = (int)sizeof(struct sockaddr_in6);
            ok = 0;
            break;
        }
    }
    freeaddrinfo(res_info);
    return ok;
}

static int wing_append_unique_ip_line(wing_bytes_rw out_buf, int64_t *pos, char seen[16][INET6_ADDRSTRLEN],
                                      int *seen_count, const char *ip_str) {
    if (ip_str == NULL || ip_str[0] == '\0') return 0;
    for (int i = 0; i < *seen_count; i++) {
        if (strcmp(seen[i], ip_str) == 0) return 0;
    }
    size_t slen = strlen(ip_str);
    if (*seen_count >= 16 || slen >= INET6_ADDRSTRLEN || *pos + (int64_t)slen + 1 > out_buf.len) return 0;
    memcpy(seen[*seen_count], ip_str, slen + 1);
    (*seen_count)++;
    wing_append_ip_line(out_buf, pos, ip_str);
    return 1;
}

// Resolves host (IPv4, IPv6, bracketed IPv6, "localhost", or DNS via getaddrinfo) into newline-separated
// canonical IP strings. `ip_family`: 0 = Auto, 1 = IPv4Only, 2 = IPv6Only. Returns byte count (> 0) or -1.
int32_t wing_net_resolve_host(wing_bytes_ro host, int32_t ip_family, wing_bytes_rw out_buf) {
    if (host.data == NULL || host.len <= 0 || host.len >= 256) return -1;
    if (ip_family < 0 || ip_family > 2 || out_buf.data == NULL || out_buf.len <= 0) return -1;
    if (wing_tcp_init() != 0) return -1;

    char host_str[256];
    if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) return -1;
    wing_strip_brackets(host_str);
    if (host_str[0] == '\0') return -1;

    int64_t pos = 0;
    char seen[16][INET6_ADDRSTRLEN];
    int seen_count = 0;

    if (strcmp(host_str, "localhost") == 0) {
        if (ip_family != 2) wing_append_unique_ip_line(out_buf, &pos, seen, &seen_count, "127.0.0.1");
        if (ip_family != 1) wing_append_unique_ip_line(out_buf, &pos, seen, &seen_count, "::1");
        return pos > 0 ? (int32_t)pos : -1;
    }

    struct sockaddr_storage ss;
    int fam = 0;
    int slen = 0;
    int req_family = (ip_family == 1) ? AF_INET : ((ip_family == 2) ? AF_INET6 : AF_UNSPEC);
    char ipbuf[INET6_ADDRSTRLEN];
    if (wing_parse_ip_sockaddr(host_str, 0, req_family, &ss, &fam, &slen) == 0) {
        int32_t n = wing_format_sockaddr_ip_port(&ss, out_buf, NULL);
        if (n <= 0 || n >= out_buf.len) return -1;
        out_buf.data[n] = '\n';
        return n + 1;
    }

    struct addrinfo hints;
    struct addrinfo *res_info = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = req_family;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host_str, NULL, &hints, &res_info) != 0 || res_info == NULL) return -1;

    for (struct addrinfo *ai = res_info; ai != NULL; ai = ai->ai_next) {
        ipbuf[0] = '\0';
        if (ai->ai_family == AF_INET && req_family != AF_INET6) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)ai->ai_addr;
            if (inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                wing_append_unique_ip_line(out_buf, &pos, seen, &seen_count, ipbuf);
            }
        } else if (ai->ai_family == AF_INET6 && req_family != AF_INET) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ai->ai_addr;
            if (inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                wing_append_unique_ip_line(out_buf, &pos, seen, &seen_count, ipbuf);
            }
        }
    }
    freeaddrinfo(res_info);
    return pos > 0 ? (int32_t)pos : -1;
}

static int64_t wing_tcp_connect_sockaddr(const struct sockaddr_storage *ss, int family,
#ifdef _WIN32
                                         int addr_len,
#else
                                         socklen_t addr_len,
#endif
                                         uint32_t timeout_ms, wing_bytes_ro local_bind_addr) {
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        return -1;
    }
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);

    int nodelay = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

    if (local_bind_addr.data != NULL && local_bind_addr.len > 0) {
        char bind_str[128];
        if (slice_to_cstr(local_bind_addr, bind_str, sizeof(bind_str)) != 0) {
            closesocket(s);
            return -1;
        }
        size_t blen = strlen(bind_str);
        wing_strip_brackets(bind_str);
        (void)blen;
        struct sockaddr_storage bind_ss;
        int bind_family = 0;
        int bind_len = 0;
        if (wing_parse_ip_sockaddr(bind_str, 0, family, &bind_ss, &bind_family, &bind_len) != 0) {
            closesocket(s);
            return -1;
        }
#ifdef _WIN32
        if (bind(s, (struct sockaddr *)&bind_ss, bind_len) != 0) {
#else
        if (bind(s, (struct sockaddr *)&bind_ss, (socklen_t)bind_len) != 0) {
#endif
            closesocket(s);
            return -1;
        }
    }

    if (timeout_ms == 0) {
        if (connect(s, (const struct sockaddr *)ss, addr_len) == SOCKET_ERROR) {
            closesocket(s);
            return -1;
        }
        return (int64_t)s;
    }

#ifdef _WIN32
    u_long nonblocking = 1;
    ioctlsocket(s, FIONBIO, &nonblocking);
#else
    int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif

    int res = connect(s, (const struct sockaddr *)ss, addr_len);
    if (res == SOCKET_ERROR) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            closesocket(s);
            return -1;
        }
#else
        if (errno != EINPROGRESS) {
            closesocket(s);
            return -1;
        }
#endif
        int sel = wing_wait_fd(s, 1, timeout_ms);
        if (sel <= 0) {
            closesocket(s);
            return -1;
        }

        int sock_err = 0;
#ifdef _WIN32
        int err_len = (int)sizeof(sock_err);
#else
        socklen_t err_len = (socklen_t)sizeof(sock_err);
#endif
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&sock_err, &err_len);
        if (sock_err != 0) {
            closesocket(s);
            return -1;
        }
    }

#ifdef _WIN32
    nonblocking = 0;
    ioctlsocket(s, FIONBIO, &nonblocking);
#else
    flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
#endif

    return (int64_t)s;
}

// Connects strictly to a numeric IPv4 or IPv6 literal without invoking DNS (getaddrinfo).
// Rejects hostnames, "localhost", and empty strings to prevent TOCTOU DNS rebinding.
int64_t wing_tcp_connect_ip(wing_bytes_ro ip, uint16_t port, uint32_t timeout_ms, int32_t ip_family,
                            wing_bytes_ro local_bind_addr) {
    if (ip.data == NULL || ip.len <= 0 || ip.len >= 128 || port == 0 || ip_family < 0 || ip_family > 2) return -1;
    wing_tcp_init();

    char ip_str[128];
    if (slice_to_cstr(ip, ip_str, sizeof(ip_str)) != 0) return -1;
    wing_strip_brackets(ip_str);
    if (ip_str[0] == '\0') return -1;

    struct sockaddr_storage ss;
    int family = 0;
    int addr_len = 0;
    int force_family = (ip_family == 1) ? AF_INET : ((ip_family == 2) ? AF_INET6 : AF_UNSPEC);
    if (wing_parse_ip_sockaddr(ip_str, port, force_family, &ss, &family, &addr_len) != 0) return -1;
    return wing_tcp_connect_sockaddr(&ss, family,
#ifdef _WIN32
                                     addr_len,
#else
                                     (socklen_t)addr_len,
#endif
                                     timeout_ms, local_bind_addr);
}

// Connects to remote host:port with timeout, address family constraint
// (0 = AF_UNSPEC, 1 = AF_INET, 2 = AF_INET6), and optional local_bind_addr bind() before connect().
int64_t wing_tcp_connect_ex(wing_bytes_ro host, uint16_t port, uint32_t timeout_ms, int32_t ip_family,
                            wing_bytes_ro local_bind_addr) {
    if (port == 0 || ip_family < 0 || ip_family > 2) return -1;
    wing_tcp_init();

    struct sockaddr_storage ss;
    int family = AF_INET;
#ifdef _WIN32
    int addr_len = 0;
#else
    socklen_t addr_len = 0;
#endif
    if (wing_resolve_tcp_host_family(host, port, 1, ip_family, &ss, &family, &addr_len) != 0) return -1;
    return wing_tcp_connect_sockaddr(&ss, family, addr_len, timeout_ms, local_bind_addr);
}

// Begins a non-blocking TCP client connection (IPv4, IPv6, or hostname).
// Sets *out_state to: 0 = connected immediately, 1 = in progress (wait POLL_WRITE), -1 = failed.
int64_t wing_tcp_connect_begin(wing_bytes_ro host, uint16_t port, int32_t *out_state) {
    if (out_state) *out_state = -1;
    if (host.data == NULL || host.len <= 0 || host.len >= 256 || port == 0) return -1;
    wing_tcp_init();

    struct sockaddr_storage ss;
    int family = AF_INET;
#ifdef _WIN32
    int addr_len = 0;
#else
    socklen_t addr_len = 0;
#endif
    if (wing_resolve_tcp_host_family(host, port, 0, 0, &ss, &family, &addr_len) != 0) return -1;

    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_prepare_nonblocking_cloexec(s);
    wing_setsockopt_int(s, IPPROTO_TCP, TCP_NODELAY, 1);

    if (connect(s, (struct sockaddr *)&ss, addr_len) == SOCKET_ERROR) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
#else
        if (errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK) {
#endif
            if (out_state) *out_state = 1;
            return (int64_t)s;
        }
        closesocket(s);
        return -1;
    }
    if (out_state) *out_state = 0;
    return (int64_t)s;
}

// Verifies completion of a non-blocking TCP/Unix connect via SO_ERROR.
// Returns 0 on successful connection, or -1 if the handshake failed.
int32_t wing_tcp_connect_finish(int64_t sock_fd) {
    if (sock_fd <= 0) return -1;
    int sock_err = 0;
#ifdef _WIN32
    int err_len = (int)sizeof(sock_err);
#else
    socklen_t err_len = (socklen_t)sizeof(sock_err);
#endif
    if (getsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_ERROR, (char *)&sock_err, &err_len) != 0) {
        return -1;
    }
    return sock_err == 0 ? 0 : -1;
}

// Non-blocking readiness poll for an in-progress TCP connect.
// Returns: 0 = connected, 1 = still in progress, -1 = failed.
int32_t wing_tcp_connect_poll(int64_t sock_fd) {
    if (sock_fd <= 0) return -1;
    int ready = wing_wait_fd((SOCKET)sock_fd, 1, 0);
    if (ready == 0) return 1;
    if (ready < 0) return -1;
    return wing_tcp_connect_finish(sock_fd);
}

// Sends bytes to socket, ensuring complete write across non-blocking transient buffers.
int32_t wing_tcp_send(int64_t sock_fd, wing_bytes_ro data) {
    if (sock_fd <= 0 || data.data == NULL || data.len <= 0) return 0;
    SOCKET s = (SOCKET)sock_fd;
    const char *ptr = (const char *)data.data;
    size_t remaining = (size_t)data.len;

    while (remaining > 0) {
#ifdef _WIN32
        int chunk = (remaining > (size_t)INT_MAX) ? INT_MAX : (int)remaining;
        int sent = send(s, ptr, chunk, 0);
        if (sent < 0) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                int64_t written64 = data.len - (int64_t)remaining;
                return written64 > 0 ? (written64 > (int64_t)INT32_MAX ? INT32_MAX : (int32_t)written64) : -2;
            }
            int64_t written64 = data.len - (int64_t)remaining;
            return written64 > 0 ? (written64 > (int64_t)INT32_MAX ? INT32_MAX : (int32_t)written64) : -1;
        }
#else
        ssize_t sent = send(s, ptr, remaining, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int64_t written64 = data.len - (int64_t)remaining;
                return written64 > 0 ? (written64 > (int64_t)INT32_MAX ? INT32_MAX : (int32_t)written64) : -2;
            }
            int64_t written64 = data.len - (int64_t)remaining;
            return written64 > 0 ? (written64 > (int64_t)INT32_MAX ? INT32_MAX : (int32_t)written64) : -1;
        }
#endif
        if (sent == 0) break;
        ptr += sent;
        remaining -= (size_t)sent;
    }
    int64_t total_written = data.len - (int64_t)remaining;
    return total_written > (int64_t)INT32_MAX ? INT32_MAX : (int32_t)total_written;
}

// Performs a single non-blocking send syscall without looping after partial writes.
int32_t wing_tcp_send_once(int64_t sock_fd, wing_bytes_ro data) {
    if (data.data == NULL || data.len <= 0) return 0;
    if (sock_fd <= 0) return -1;
    SOCKET s = (SOCKET)sock_fd;
#ifdef _WIN32
    int sent = send(s, (const char *)data.data, wing_clamp_win_len(data.len), 0);
    if (sent < 0) {
        return (WSAGetLastError() == WSAEWOULDBLOCK) ? -2 : -1;
    }
    return (int32_t)sent;
#else
    size_t req_len = data.len > (int64_t)INT32_MAX ? (size_t)INT32_MAX : (size_t)data.len;
    ssize_t sent = 0;
    do {
        sent = send((int)s, data.data, req_len, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
    return (int32_t)sent;
#endif
}

// Receives bytes from socket into slice buffer.
int32_t wing_tcp_recv(int64_t sock_fd, wing_bytes_rw buf, uint32_t timeout_ms) {
    if (sock_fd <= 0 || buf.data == NULL || buf.len <= 0) return -1;
    SOCKET s = (SOCKET)sock_fd;

    if (timeout_ms > 0) {
        int sel = wing_wait_fd(s, 0, timeout_ms);
        if (sel == 0) return -2; // Timeout
        if (sel < 0) return -1;  // Error
    }

#ifdef _WIN32
    int recvd = recv(s, (char *)buf.data, wing_clamp_win_len(buf.len), 0);
    if (recvd < 0 && WSAGetLastError() == WSAEWOULDBLOCK) return -2;
    return (int32_t)recvd;
#else
    ssize_t recvd = 0;
    size_t req_len = buf.len > (int64_t)INT32_MAX ? (size_t)INT32_MAX : (size_t)buf.len;
    do {
        recvd = recv(s, (char *)buf.data, req_len, 0);
    } while (recvd < 0 && errno == EINTR);
    if (recvd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
    return (int32_t)recvd;
#endif
}

// Closes socket handle.
void wing_tcp_close(int64_t sock_fd) {
#ifdef _WIN32
    if (sock_fd > 0) {
        closesocket((SOCKET)sock_fd);
    }
#else
    if (sock_fd >= 0 && sock_fd <= (int64_t)INT_MAX) {
        closesocket((SOCKET)sock_fd);
    }
#endif
}

// Shuts down socket send/receive channels (how: 0=SHUT_RD, 1=SHUT_WR, 2=SHUT_RDWR).
int32_t wing_tcp_shutdown(int64_t sock_fd, int32_t how) {
    if (sock_fd <= 0) return -1;
#if defined(__wasm__)
    if (sock_fd >= WASM_MAX_SOCKETS || !g_wasm_sockets[sock_fd].active) return -1;
    if (how == 1 || how == 2) {
        g_wasm_sockets[sock_fd].write_shut = 1;
    }
    return 0;
#elif defined(_WIN32)
    int win_how = SD_SEND;
    if (how == 0)
        win_how = SD_RECEIVE;
    else if (how == 2)
        win_how = SD_BOTH;
    return shutdown((SOCKET)sock_fd, win_how) == 0 ? 0 : -1;
#else
    if (sock_fd > (int64_t)INT_MAX) return -1;
    int posix_how = SHUT_WR;
    if (how == 0)
        posix_how = SHUT_RD;
    else if (how == 2)
        posix_how = SHUT_RDWR;
    return shutdown((int)sock_fd, posix_how) == 0 ? 0 : -1;
#endif
}

// Configures SO_LINGER on socket (onoff: 0/1, linger_sec: timeout in seconds).
int32_t wing_tcp_set_linger(int64_t sock_fd, int32_t onoff, int32_t linger_sec) {
#ifdef _WIN32
    if (sock_fd <= 0) return -1;
#else
    if (sock_fd < 0 || sock_fd > (int64_t)INT_MAX) return -1;
#endif
#if defined(__wasm__)
    (void)onoff;
    (void)linger_sec;
    return 0;
#else
    int32_t clamped = linger_sec;
    if (clamped < 0) clamped = 0;
    if (clamped > 65535) clamped = 65535;
    struct linger l;
#ifdef _WIN32
    l.l_onoff = (u_short)(onoff ? 1 : 0);
    l.l_linger = (u_short)clamped;
#else
    l.l_onoff = onoff ? 1 : 0;
    l.l_linger = clamped;
#endif
    return setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_LINGER, (const char *)&l, sizeof(l)) == 0 ? 0 : -1;
#endif
}

// Configures TCP_NODELAY (Nagle algorithm bypass) on socket.
int32_t wing_tcp_set_nodelay(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(__wasm__)
    (void)enable;
    return 0;
#else
    int val = enable ? 1 : 0;
    return setsockopt((SOCKET)sock_fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#endif
}

// Configures SO_REUSEADDR on socket.
int32_t wing_tcp_set_reuseaddr(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(__wasm__)
    (void)enable;
    return 0;
#elif defined(_WIN32)
    int val = enable ? 1 : 0;
    int res = setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&val, sizeof(val));
    if (res != 0) {
        int err = WSAGetLastError();
        if (err == WSAEINVAL) return 0; // Already bound with SO_EXCLUSIVEADDRUSE
        return -1;
    }
    return 0;
#else
    int val = enable ? 1 : 0;
    return setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#endif
}

// Configures SO_REUSEPORT on socket (Linux / FreeBSD).
int32_t wing_tcp_set_reuseport(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(__wasm__)
    (void)enable;
    return 0;
#elif defined(SO_REUSEPORT)
    int val = enable ? 1 : 0;
    return setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_REUSEPORT, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)enable;
    return 0;
#endif
}

// Configures TCP_DEFER_ACCEPT (Linux) or SO_ACCEPTFILTER (FreeBSD) to defer accept until first data packet arrives.
int32_t wing_tcp_set_defer_accept(int64_t sock_fd, int32_t timeout_sec) {
    if (sock_fd <= 0) return -1;
#if defined(__linux__) && defined(TCP_DEFER_ACCEPT)
    int val = timeout_sec > 0 ? timeout_sec : 1;
    return setsockopt((int)sock_fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, (const void *)&val, sizeof(val));
#elif defined(__FreeBSD__) && defined(SO_ACCEPTFILTER)
    struct accept_filter_arg afa;
    memset(&afa, 0, sizeof(afa));
    strncpy(afa.af_name, "dataready", sizeof(afa.af_name) - 1);
    return setsockopt((int)sock_fd, SOL_SOCKET, SO_ACCEPTFILTER, &afa, sizeof(afa));
#else
    (void)timeout_sec;
    return 0; // Graceful no-op on platforms without kernel defer-accept
#endif
}

// Configures TCP_USER_TIMEOUT (Linux RFC 5482) to aggressively abort connection on dead peer.
int32_t wing_tcp_set_user_timeout(int64_t sock_fd, uint32_t timeout_ms) {
    if (sock_fd <= 0) return -1;
#if defined(__linux__) && defined(TCP_USER_TIMEOUT)
    unsigned int val = timeout_ms;
    return setsockopt((int)sock_fd, IPPROTO_TCP, TCP_USER_TIMEOUT, (const void *)&val, sizeof(val));
#else
    (void)timeout_ms;
    return 0;
#endif
}

// Configures aggressive SO_KEEPALIVE profile (idle seconds, interval seconds, count).
int32_t wing_tcp_set_keepalive_params(int64_t sock_fd, int32_t idle_sec, int32_t intvl_sec, int32_t cnt) {
    if (sock_fd <= 0) return -1;
    int opt = 1;
    if (setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&opt, sizeof(opt)) != 0) return -1;
#ifdef _WIN32
    (void)cnt;
#if defined(TCP_KEEPCNT)
    if (cnt > 0) {
        DWORD keepcnt = (DWORD)cnt;
        if (setsockopt((SOCKET)sock_fd, IPPROTO_TCP, TCP_KEEPCNT, (const char *)&keepcnt, sizeof(keepcnt)) != 0) {
            return -1;
        }
    }
#endif
    struct tcp_keepalive settings;
    settings.onoff = 1;
    uint64_t idle_ms = (idle_sec > 0) ? ((uint64_t)idle_sec * 1000ULL) : 1000ULL;
    uint64_t intvl_ms = (intvl_sec > 0) ? ((uint64_t)intvl_sec * 1000ULL) : 1000ULL;
    settings.keepalivetime = (u_long)(idle_ms > (uint64_t)ULONG_MAX ? (uint64_t)ULONG_MAX : idle_ms);
    settings.keepaliveinterval = (u_long)(intvl_ms > (uint64_t)ULONG_MAX ? (uint64_t)ULONG_MAX : intvl_ms);
    DWORD bytes_ret = 0;
    return (WSAIoctl((SOCKET)sock_fd, SIO_KEEPALIVE_VALS, &settings, sizeof(settings), NULL, 0, &bytes_ret, NULL,
                     NULL) == 0)
               ? 0
               : -1;
#elif defined(__linux__)
    if (idle_sec > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle_sec, sizeof(idle_sec)) != 0) {
        return -1;
    }
    if (intvl_sec > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl_sec, sizeof(intvl_sec)) != 0) {
        return -1;
    }
    if (cnt > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt)) != 0) {
        return -1;
    }
    return 0;
#elif defined(__APPLE__)
    if (idle_sec > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle_sec, sizeof(idle_sec)) != 0) {
        return -1;
    }
    if (intvl_sec > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl_sec, sizeof(intvl_sec)) != 0) {
        return -1;
    }
    if (cnt > 0 && setsockopt((int)sock_fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt)) != 0) {
        return -1;
    }
    return 0;
#else
    (void)idle_sec;
    (void)intvl_sec;
    (void)cnt;
    return 0;
#endif
}

// Limits SYN retransmissions on connect (TCP_SYNCNT on Linux).
int32_t wing_tcp_set_syn_retries(int64_t sock_fd, int32_t count) {
    if (sock_fd <= 0) return -1;
#if defined(__linux__) && defined(TCP_SYNCNT)
    return setsockopt((int)sock_fd, IPPROTO_TCP, TCP_SYNCNT, (const void *)&count, sizeof(count));
#else
    (void)count;
    return 0;
#endif
}

// Configures TCP Fast Open (TCP_FASTOPEN, RFC 7413).
int32_t wing_tcp_set_fastopen(int64_t sock_fd, int32_t qlen) {
    if (sock_fd <= 0) return -1;
#if defined(_WIN32)
#ifdef TCP_FASTOPEN
    int val = qlen > 0 ? qlen : 512;
    return setsockopt((SOCKET)sock_fd, IPPROTO_TCP, TCP_FASTOPEN, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)qlen;
    return 0;
#endif
#elif defined(TCP_FASTOPEN)
    int val = qlen > 0 ? qlen : 512;
    return setsockopt((SOCKET)sock_fd, IPPROTO_TCP, TCP_FASTOPEN, (const void *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)qlen;
    return 0;
#endif
}

// Sends initial data with SYN under TCP Fast Open (RFC 7413).
// For unconnected sockets, pass destination host:port to `wing_tcp_send_fastopen_to` (uses sendto + MSG_FASTOPEN).
int32_t wing_tcp_send_fastopen_to(int64_t sock_fd, wing_bytes_ro host, uint16_t port, wing_bytes_ro data) {
    if (sock_fd <= 0 || host.data == NULL || host.len <= 0 || port == 0 || data.data == NULL || data.len <= 0) {
        return -1;
    }
    struct sockaddr_storage ss;
    int family = AF_INET;
#ifdef _WIN32
    int addr_len = 0;
#else
    socklen_t addr_len = 0;
#endif
    if (wing_resolve_tcp_host_family(host, port, 0, 0, &ss, &family, &addr_len) != 0) {
        return -1;
    }
#if defined(__linux__) && defined(MSG_FASTOPEN)
    ssize_t res = 0;
    do {
        res = sendto((int)sock_fd, (const void *)data.data, (size_t)data.len, MSG_FASTOPEN | MSG_NOSIGNAL,
                     (struct sockaddr *)&ss, addr_len);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS) return -2;
        return -1;
    }
    return res > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)res;
#else
    if (connect((SOCKET)sock_fd, (struct sockaddr *)&ss, addr_len) == SOCKET_ERROR) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS && err != WSAEISCONN) return -1;
#else
        if (errno != EINPROGRESS && errno != EALREADY && errno != EISCONN) return -1;
#endif
    }
    return wing_tcp_send(sock_fd, data);
#endif
}

int32_t wing_tcp_send_fastopen(int64_t sock_fd, wing_bytes_ro data) {
    if (sock_fd <= 0 || data.data == NULL || data.len <= 0) return 0;
#if defined(__linux__) && defined(MSG_FASTOPEN)
    struct sockaddr_storage peer;
    socklen_t plen = (socklen_t)sizeof(peer);
    if (getpeername((int)sock_fd, (struct sockaddr *)&peer, &plen) != 0) {
        return -1;
    }
    ssize_t res = 0;
    do {
        res = sendto((int)sock_fd, (const void *)data.data, (size_t)data.len, MSG_FASTOPEN | MSG_NOSIGNAL, NULL, 0);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS) return -2;
        return -1;
    }
    return res > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)res;
#else
    return wing_tcp_send(sock_fd, data);
#endif
}

// Configures IP_TOS octet (RFC 3168 Section 6.1.1).
int32_t wing_tcp_set_tos(int64_t sock_fd, int32_t tos) {
    if (sock_fd <= 0) return -1;
#if defined(_WIN32)
#ifdef IP_TOS
    int val = tos;
    return setsockopt((SOCKET)sock_fd, IPPROTO_IP, IP_TOS, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)tos;
    return 0;
#endif
#elif defined(IP_TOS)
    int val = tos;
    return setsockopt((SOCKET)sock_fd, IPPROTO_IP, IP_TOS, (const void *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)tos;
    return 0;
#endif
}

// Configures IPV6_TCLASS octet (RFC 3168 Section 6.1.1).
int32_t wing_tcp_set_tclass(int64_t sock_fd, int32_t tclass) {
    if (sock_fd <= 0) return -1;
#if defined(_WIN32)
#ifdef IPV6_TCLASS
    int val = tclass;
    return setsockopt((SOCKET)sock_fd, IPPROTO_IPV6, IPV6_TCLASS, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)tclass;
    return 0;
#endif
#elif defined(IPV6_TCLASS)
    int val = tclass;
    return setsockopt((SOCKET)sock_fd, IPPROTO_IPV6, IPV6_TCLASS, (const void *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)tclass;
    return 0;
#endif
}

// Queries kernel backlog of unacknowledged / unsent bytes in output queue.
int64_t wing_tcp_get_notsent_bytes(int64_t sock_fd) {
    if (sock_fd <= 0) return -1;
#if defined(TIOCOUTQ)
    int outq = 0;
    if (ioctl((int)sock_fd, TIOCOUTQ, &outq) == 0) {
        return (int64_t)outq;
    }
#endif
    return 0;
}

// Queries number of readable bytes currently available in socket receive buffer (FIONREAD).
int64_t wing_tcp_get_readable_bytes(int64_t sock_fd) {
    if (sock_fd <= 0) return -1;
#ifdef _WIN32
    u_long bytes = 0;
    if (ioctlsocket((SOCKET)sock_fd, FIONREAD, &bytes) == 0) {
        return (int64_t)bytes;
    }
#else
    int bytes = 0;
    if (ioctl((int)sock_fd, FIONREAD, &bytes) == 0) {
        return (int64_t)bytes;
    }
#endif
    return -1;
}

// Sends two slices (e.g. HTTP header and body) via vectored I/O in 1 syscall.
// Eliminates buffer concatenation in user space, matching uWebSockets bsd_write2.
int32_t wing_tcp_send2(int64_t sock_fd, wing_bytes_ro hdr, wing_bytes_ro payload) {
#ifdef _WIN32
    if (sock_fd <= 0) return 0;
    WSABUF bufs[2];
    DWORD count = 0;
    ULONG budget = (ULONG)INT32_MAX;
    if (hdr.data != NULL && hdr.len > 0) {
        ULONG hlen = wing_clamp_win_ulong(hdr.len, budget);
        bufs[count].buf = (char *)hdr.data;
        bufs[count].len = hlen;
        budget -= hlen;
        count++;
    }
    if (budget > 0 && payload.data != NULL && payload.len > 0) {
        ULONG plen = wing_clamp_win_ulong(payload.len, budget);
        bufs[count].buf = (char *)payload.data;
        bufs[count].len = plen;
        count++;
    }
    if (count == 0) return 0;
    DWORD sent = 0;
    int res = WSASend((SOCKET)sock_fd, bufs, count, &sent, 0, NULL, NULL);
    if (res == 0) return sent > (DWORD)INT32_MAX ? INT32_MAX : (int32_t)sent;
    if (WSAGetLastError() == WSAEWOULDBLOCK) return -2;
    return -1;
#else
    if (sock_fd < 0) return 0;
    struct iovec bufs[2];
    int count = 0;
    if (hdr.data != NULL && hdr.len > 0) {
        bufs[count].iov_base = (void *)hdr.data;
        bufs[count].iov_len = (size_t)hdr.len;
        count++;
    }
    if (payload.data != NULL && payload.len > 0) {
        bufs[count].iov_base = (void *)payload.data;
        bufs[count].iov_len = (size_t)payload.len;
        count++;
    }
    if (count == 0) return 0;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = bufs;
    msg.msg_iovlen = (size_t)count;
    ssize_t sent = 0;
    do {
        sent = sendmsg((int)sock_fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    return sent > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)sent;
#endif
}

#if defined(__linux__)
#include <sys/epoll.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) ||                     \
    defined(__DragonFly__)
#include <sys/event.h>
#define WING_EPOLL_KQUEUE 1

typedef struct {
    int fd;
    uint32_t events;
    uint64_t udata;
} wing_kq_reg;

typedef struct wing_kq_map {
    int kq_fd;
    wing_kq_reg *items;
    size_t count;
    size_t cap;
    struct wing_kq_map *next;
} wing_kq_map;

static pthread_mutex_t g_kq_ep_lock = PTHREAD_MUTEX_INITIALIZER;
static wing_kq_map *g_kq_ep_head = NULL;

static wing_kq_map *kq_ep_find_locked(int kq_fd) {
    for (wing_kq_map *m = g_kq_ep_head; m != NULL; m = m->next) {
        if (m->kq_fd == kq_fd) return m;
    }
    return NULL;
}

#else
// Windows dynamic WSAPoll context managed via generational handle table (zero raw pointer casts).
typedef struct {
    wing_ht_lock_t lock;
    SOCKET *fds;
    uint32_t *events;
    uint64_t *udata;
    int count;
    int cap;
} wing_poll_ctx_t;

#define WING_POLL_MAX_HANDLES 4096u
static wing_hslot_t g_win_poll_slots[WING_POLL_MAX_HANDLES];
static wing_htable_t g_win_poll_table = {WING_HT_LOCK_INIT, WING_POLL_MAX_HANDLES, 1u, 0u, g_win_poll_slots};
#endif

// Configures socket non-blocking mode (O_NONBLOCK on POSIX, FIONBIO on Windows).
int32_t wing_tcp_set_nonblocking(int64_t sock_fd, int32_t nonblocking) {
    if (sock_fd <= 0) return -1;
#ifdef _WIN32
    u_long mode = nonblocking ? 1 : 0;
    return ioctlsocket((SOCKET)sock_fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl((int)sock_fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl((int)sock_fd, F_SETFL, nonblocking ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)) == 0 ? 0 : -1;
#endif
}

// Accepts an incoming connection immediately in non-blocking mode without timeout.
// Returns socket fd (> 0), -1 on EAGAIN/EWOULDBLOCK, -3 on EMFILE/ENFILE/ENOBUFS/ENOMEM,
// -4 on ECONNABORTED/EPROTO/EINTR, or -2 on other errors.
int64_t wing_tcp_accept_nonblocking(int64_t listener_fd) {
#ifdef _WIN32
    if (listener_fd <= 0) return -2;
#else
    if (listener_fd < 0) return -2;
#endif
    SOCKET l = (SOCKET)listener_fd;
    int ready = wing_wait_fd(l, 0, 0);
    if (ready == 0) return -1;
    if (ready < 0) return wing_classify_accept_err(wing_last_sock_err());

#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    int client_sock = accept4((int)l, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_sock < 0) {
        return wing_classify_accept_err(errno);
    }
    client_sock = wing_avoid_fd_zero(client_sock);
    if (client_sock < 0) return -2;
#else
    SOCKET client_sock = accept(l, NULL, NULL);
    if (client_sock == INVALID_SOCKET) {
        return wing_classify_accept_err(wing_last_sock_err());
    }
#ifdef _WIN32
    SetHandleInformation((HANDLE)client_sock, HANDLE_FLAG_INHERIT, 0);
    u_long mode = 1;
    ioctlsocket(client_sock, FIONBIO, &mode);
#else
    client_sock = wing_avoid_fd_zero(client_sock);
    if (client_sock == INVALID_SOCKET) return -2;
    wing_set_cloexec(client_sock);
    int flags = fcntl(client_sock, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(client_sock, F_SETFL, flags | O_NONBLOCK);
#endif
#endif

    int nodelay = 1;
    wing_set_nosigpipe(client_sock);
    setsockopt(client_sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
#if defined(__linux__) && defined(TCP_QUICKACK)
    setsockopt(client_sock, IPPROTO_TCP, TCP_QUICKACK, &nodelay, sizeof(nodelay));
#endif

    return (int64_t)client_sock;
}

// Sets TCP_QUICKACK (Linux delayed ACK bypass) on socket.
// Prevents 40ms delayed ACK stalls under high-throughput request/response ping-pong.
int32_t wing_tcp_set_quickack(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(__linux__) && defined(TCP_QUICKACK)
    int opt = enable ? 1 : 0;
    return setsockopt((int)sock_fd, IPPROTO_TCP, TCP_QUICKACK, &opt, sizeof(opt));
#else
    (void)enable;
    return 0; // No-op on Windows/macOS
#endif
}

// Configures TCP_CORK (Linux) to coalesce partial frames at kernel network stack level.
int32_t wing_tcp_set_cork(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(__linux__) && defined(TCP_CORK)
    return wing_setsockopt_int((SOCKET)sock_fd, IPPROTO_TCP, TCP_CORK, enable ? 1 : 0);
#else
    (void)enable;
    return 0; // No-op on Windows/macOS
#endif
}

// ---- Share-Nothing Epoll / Reactor Multiplexer C Engine ---------------------

#if defined(__linux__)

int64_t wing_epoll_create(void) {
    int fd = epoll_create1(EPOLL_CLOEXEC);
    if (fd < 0) return -1;
    fd = wing_avoid_fd_zero(fd);
    return fd < 0 ? -1 : (int64_t)fd;
}

int32_t wing_epoll_add(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    struct epoll_event ev;
    ev.events = events;
    ev.data.u64 = udata;
    return epoll_ctl((int)epfd, EPOLL_CTL_ADD, (int)sock_fd, &ev) == 0 ? 0 : -1;
}

int32_t wing_epoll_mod(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    struct epoll_event ev;
    ev.events = events;
    ev.data.u64 = udata;
    return epoll_ctl((int)epfd, EPOLL_CTL_MOD, (int)sock_fd, &ev) == 0 ? 0 : -1;
}

int32_t wing_epoll_del(int64_t epfd, int64_t sock_fd) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    return epoll_ctl((int)epfd, EPOLL_CTL_DEL, (int)sock_fd, NULL) == 0 ? 0 : -1;
}

static int32_t wing_epoll_wait_impl(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                                    wing_slice_u32 out_events, int has_events, int32_t timeout_ms) {
    if (epfd < 0) return -1;
    if (out_udata.data == NULL || out_udata.len <= 0) return 0;
    int64_t lim = out_udata.len;
    if (has_events) {
        if (out_events.data == NULL || out_events.len <= 0) return 0;
        if (out_events.len < lim) lim = out_events.len;
    }
    int max_ev = (int)(lim < 1024 ? lim : 1024);
    struct epoll_event evs[1024];
    int n = epoll_wait((int)epfd, evs, max_ev, timeout_ms);
    if (n < 0) return (errno == EINTR) ? -4 : -1;
    if (n == 0) return 0;
    for (int i = 0; i < n; i++) {
        if (out_fds.data != NULL && i < out_fds.len) {
            out_fds.data[i] = -1;
        }
        out_udata.data[i] = evs[i].data.u64;
        if (has_events) {
            uint32_t mask = 0;
            if (evs[i].events & EPOLLIN) mask |= 1U;
            if (evs[i].events & EPOLLOUT) mask |= 2U;
            if (evs[i].events & EPOLLERR) mask |= 4U;
            if (evs[i].events & (EPOLLHUP
#ifdef EPOLLRDHUP
                                 | EPOLLRDHUP
#endif
                                 )) {
                mask |= 8U;
            }
            out_events.data[i] = mask;
        }
    }
    return n;
}

int32_t wing_epoll_wait(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata, int32_t timeout_ms) {
    wing_slice_u32 empty_ev = {NULL, 0};
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, empty_ev, 0, timeout_ms);
}

int32_t wing_epoll_wait_events(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                               wing_slice_u32 out_events, int32_t timeout_ms) {
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, out_events, 1, timeout_ms);
}

void wing_epoll_close(int64_t epfd) {
    if (epfd < 0) return;
    close((int)epfd);
}

#elif defined(WING_EPOLL_KQUEUE)

static int kq_apply_fd_changes(int kq_fd, int fd, uint32_t old_ev, uint32_t new_ev, uint64_t udata) {
    struct kevent chg[2];
    int n = 0;
#if defined(__NetBSD__)
    intptr_t ud = (intptr_t)(uintptr_t)udata;
#else
    void *ud = (void *)(uintptr_t)udata;
#endif
    uint16_t edge = (new_ev & 0x80000000U) ? EV_CLEAR : 0;
    int want_r = (new_ev & 1U) != 0;
    int had_r = (old_ev & 1U) != 0;
    if (want_r) {
        EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_READ, (uint16_t)(EV_ADD | EV_ENABLE | edge), 0, 0, ud);
    } else if (had_r) {
        EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    int want_w = (new_ev & 4U) != 0;
    int had_w = (old_ev & 4U) != 0;
    if (want_w) {
        EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, (uint16_t)(EV_ADD | EV_ENABLE | edge), 0, 0, ud);
    } else if (had_w) {
        EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n == 0) return 0;
    struct timespec zero_ts = {0, 0};
    int rc = kevent(kq_fd, chg, n, NULL, 0, &zero_ts);
    return rc < 0 ? -1 : 0;
}

int64_t wing_epoll_create(void) {
    int kq = kqueue();
    if (kq < 0) return -1;
    kq = wing_avoid_fd_zero(kq);
    if (kq < 0) return -1;
    wing_set_cloexec((SOCKET)kq);
    wing_kq_map *m = (wing_kq_map *)calloc(1, sizeof(wing_kq_map));
    if (!m) {
        close(kq);
        return -1;
    }
    m->kq_fd = kq;
    pthread_mutex_lock(&g_kq_ep_lock);
    m->next = g_kq_ep_head;
    g_kq_ep_head = m;
    pthread_mutex_unlock(&g_kq_ep_lock);
    return (int64_t)kq;
}

int32_t wing_epoll_add(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    pthread_mutex_lock(&g_kq_ep_lock);
    wing_kq_map *m = kq_ep_find_locked((int)epfd);
    if (!m) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    size_t found_idx = (size_t)-1;
    uint32_t old_ev = 0;
    for (size_t i = 0; i < m->count; i++) {
        if (m->items[i].fd == (int)sock_fd) {
            found_idx = i;
            old_ev = m->items[i].events;
            break;
        }
    }
    if (found_idx == (size_t)-1 && m->count >= m->cap) {
        size_t ncap = m->cap == 0 ? 64U : m->cap * 2U;
        wing_kq_reg *ni = (wing_kq_reg *)realloc(m->items, ncap * sizeof(wing_kq_reg));
        if (!ni) {
            pthread_mutex_unlock(&g_kq_ep_lock);
            return -1;
        }
        m->items = ni;
        m->cap = ncap;
    }
    if (kq_apply_fd_changes((int)epfd, (int)sock_fd, old_ev, events, udata) != 0) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    if (found_idx != (size_t)-1) {
        m->items[found_idx].events = events;
        m->items[found_idx].udata = udata;
    } else {
        m->items[m->count++] = (wing_kq_reg){(int)sock_fd, events, udata};
    }
    pthread_mutex_unlock(&g_kq_ep_lock);
    return 0;
}

int32_t wing_epoll_mod(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    pthread_mutex_lock(&g_kq_ep_lock);
    wing_kq_map *m = kq_ep_find_locked((int)epfd);
    if (!m) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    size_t idx = (size_t)-1;
    for (size_t i = 0; i < m->count; i++) {
        if (m->items[i].fd == (int)sock_fd) {
            idx = i;
            break;
        }
    }
    if (idx == (size_t)-1) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    if (kq_apply_fd_changes((int)epfd, (int)sock_fd, m->items[idx].events, events, udata) != 0) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    m->items[idx].events = events;
    m->items[idx].udata = udata;
    pthread_mutex_unlock(&g_kq_ep_lock);
    return 0;
}

int32_t wing_epoll_del(int64_t epfd, int64_t sock_fd) {
    if (epfd < 0 || sock_fd <= 0) return -1;
    pthread_mutex_lock(&g_kq_ep_lock);
    wing_kq_map *m = kq_ep_find_locked((int)epfd);
    if (!m) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    size_t idx = (size_t)-1;
    for (size_t i = 0; i < m->count; i++) {
        if (m->items[i].fd == (int)sock_fd) {
            idx = i;
            break;
        }
    }
    if (idx == (size_t)-1) {
        pthread_mutex_unlock(&g_kq_ep_lock);
        return -1;
    }
    uint32_t old_ev = m->items[idx].events;
    m->items[idx] = m->items[m->count - 1U];
    m->count--;
    (void)kq_apply_fd_changes((int)epfd, (int)sock_fd, old_ev, 0, 0);
    pthread_mutex_unlock(&g_kq_ep_lock);
    return 0;
}

static int32_t wing_epoll_wait_impl(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                                    wing_slice_u32 out_events, int has_events, int32_t timeout_ms) {
    if (epfd < 0) return -1;
    if (out_udata.data == NULL || out_udata.len <= 0) return 0;
    int64_t lim = out_udata.len;
    if (has_events) {
        if (out_events.data == NULL || out_events.len <= 0) return 0;
        if (out_events.len < lim) lim = out_events.len;
    }
    if (out_fds.data != NULL && out_fds.len > 0 && out_fds.len < lim) lim = out_fds.len;
    int max_ev = (int)(lim < 1024 ? lim : 1024);
    if (max_ev <= 0) return 0;
    struct kevent kevs[1024];
    struct timespec ts;
    struct timespec *pts = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        pts = &ts;
    }
    int n = kevent((int)epfd, NULL, 0, kevs, max_ev, pts);
    if (n < 0) return (errno == EINTR) ? -4 : -1;
    if (n == 0) return 0;
    for (int i = 0; i < n; i++) {
        if (out_fds.data != NULL && i < out_fds.len) {
            out_fds.data[i] = (int64_t)kevs[i].ident;
        }
        out_udata.data[i] = (uint64_t)(uintptr_t)kevs[i].udata;
        if (has_events) {
            uint32_t mask = 0;
            if (kevs[i].filter == EVFILT_READ) mask |= 1U;
            if (kevs[i].filter == EVFILT_WRITE) mask |= 2U;
            if (kevs[i].flags & EV_ERROR) mask |= 4U;
            if (kevs[i].flags & EV_EOF) mask |= 8U;
            out_events.data[i] = mask;
        }
    }
    return n;
}

int32_t wing_epoll_wait(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata, int32_t timeout_ms) {
    wing_slice_u32 empty_ev = {NULL, 0};
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, empty_ev, 0, timeout_ms);
}

int32_t wing_epoll_wait_events(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                               wing_slice_u32 out_events, int32_t timeout_ms) {
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, out_events, 1, timeout_ms);
}

void wing_epoll_close(int64_t epfd) {
    if (epfd < 0) return;
    pthread_mutex_lock(&g_kq_ep_lock);
    wing_kq_map **pp = &g_kq_ep_head;
    wing_kq_map *victim = NULL;
    while (*pp != NULL) {
        if ((*pp)->kq_fd == (int)epfd) {
            victim = *pp;
            *pp = victim->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_kq_ep_lock);
    if (victim != NULL) {
        free(victim->items);
        free(victim);
    }
    close((int)epfd);
}

#else

static void win_poll_ctx_free(wing_poll_ctx_t *ctx) {
    if (!ctx) return;
    free(ctx->fds);
    free(ctx->events);
    free(ctx->udata);
    free(ctx);
}

int64_t wing_epoll_create(void) {
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)calloc(1, sizeof(wing_poll_ctx_t));
    if (!ctx) return -1;
    ctx->lock = (wing_ht_lock_t)WING_HT_LOCK_INIT;
    uint64_t h = wing_ht_insert(&g_win_poll_table, ctx);
    if (h == 0) {
        win_poll_ctx_free(ctx);
        return -1;
    }
    return (int64_t)h;
}

int32_t wing_epoll_add(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd <= 0 || sock_fd <= 0) return -1;
    wing_hslot_t *slot = NULL;
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)wing_ht_acquire(&g_win_poll_table, (uint64_t)epfd, &slot);
    if (!ctx) return -1;
    wing_ht_lock(&ctx->lock);
    for (int i = 0; i < ctx->count; i++) {
        if (ctx->fds[i] == (SOCKET)sock_fd) {
            ctx->events[i] = events;
            ctx->udata[i] = udata;
            wing_ht_unlock(&ctx->lock);
            wing_ht_release(slot);
            return 0;
        }
    }
    if (ctx->count >= ctx->cap) {
        int ncap = ctx->cap == 0 ? 64 : ctx->cap * 2;
        if (ncap > 65536) {
            wing_ht_unlock(&ctx->lock);
            wing_ht_release(slot);
            return -1;
        }
        SOCKET *nf = (SOCKET *)realloc(ctx->fds, (size_t)ncap * sizeof(SOCKET));
        uint32_t *ne = (uint32_t *)realloc(ctx->events, (size_t)ncap * sizeof(uint32_t));
        uint64_t *nu = (uint64_t *)realloc(ctx->udata, (size_t)ncap * sizeof(uint64_t));
        if (!nf || !ne || !nu) {
            if (nf) ctx->fds = nf;
            if (ne) ctx->events = ne;
            if (nu) ctx->udata = nu;
            wing_ht_unlock(&ctx->lock);
            wing_ht_release(slot);
            return -1;
        }
        ctx->fds = nf;
        ctx->events = ne;
        ctx->udata = nu;
        ctx->cap = ncap;
    }
    ctx->fds[ctx->count] = (SOCKET)sock_fd;
    ctx->events[ctx->count] = events;
    ctx->udata[ctx->count] = udata;
    ctx->count++;
    wing_ht_unlock(&ctx->lock);
    wing_ht_release(slot);
    return 0;
}

int32_t wing_epoll_mod(int64_t epfd, int64_t sock_fd, uint32_t events, uint64_t udata) {
    if (epfd <= 0 || sock_fd <= 0) return -1;
    wing_hslot_t *slot = NULL;
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)wing_ht_acquire(&g_win_poll_table, (uint64_t)epfd, &slot);
    if (!ctx) return -1;
    wing_ht_lock(&ctx->lock);
    int rc = -1;
    for (int i = 0; i < ctx->count; i++) {
        if (ctx->fds[i] == (SOCKET)sock_fd) {
            ctx->events[i] = events;
            ctx->udata[i] = udata;
            rc = 0;
            break;
        }
    }
    wing_ht_unlock(&ctx->lock);
    wing_ht_release(slot);
    return rc;
}

int32_t wing_epoll_del(int64_t epfd, int64_t sock_fd) {
    if (epfd <= 0 || sock_fd <= 0) return -1;
    wing_hslot_t *slot = NULL;
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)wing_ht_acquire(&g_win_poll_table, (uint64_t)epfd, &slot);
    if (!ctx) return -1;
    wing_ht_lock(&ctx->lock);
    int rc = -1;
    for (int i = 0; i < ctx->count; i++) {
        if (ctx->fds[i] == (SOCKET)sock_fd) {
            ctx->count--;
            ctx->fds[i] = ctx->fds[ctx->count];
            ctx->events[i] = ctx->events[ctx->count];
            ctx->udata[i] = ctx->udata[ctx->count];
            rc = 0;
            break;
        }
    }
    wing_ht_unlock(&ctx->lock);
    wing_ht_release(slot);
    return rc;
}

static int32_t wing_epoll_wait_impl(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                                    wing_slice_u32 out_events, int has_events, int32_t timeout_ms) {
    if (epfd <= 0) return -1;
    int limit = (out_udata.data != NULL && out_udata.len > 0) ? (int)out_udata.len : 0;
    if (has_events) {
        if (out_events.data == NULL || out_events.len <= 0) return 0;
        if (limit == 0 || (int)out_events.len < limit) limit = (int)out_events.len;
    }
    if (out_fds.data != NULL && out_fds.len > 0 && (limit == 0 || (int)out_fds.len < limit)) {
        limit = (int)out_fds.len;
    }
    if (limit <= 0) return 0;

    wing_hslot_t *slot = NULL;
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)wing_ht_acquire(&g_win_poll_table, (uint64_t)epfd, &slot);
    if (!ctx) return -1;

    WSAPOLLFD small_pfd[64];
    uint64_t small_ud[64];
    WSAPOLLFD *heap_pfd = NULL;
    uint64_t *heap_ud = NULL;

    wing_ht_lock(&ctx->lock);
    int count = ctx->count;
    if (count <= 0) {
        wing_ht_unlock(&ctx->lock);
        wing_ht_release(slot);
        return 0;
    }
    WSAPOLLFD *pfd = small_pfd;
    uint64_t *ud = small_ud;
    if (count > 64) {
        heap_pfd = (WSAPOLLFD *)malloc((size_t)count * sizeof(WSAPOLLFD));
        heap_ud = (uint64_t *)malloc((size_t)count * sizeof(uint64_t));
        if (!heap_pfd || !heap_ud) {
            free(heap_pfd);
            free(heap_ud);
            wing_ht_unlock(&ctx->lock);
            wing_ht_release(slot);
            return 0;
        }
        pfd = heap_pfd;
        ud = heap_ud;
    }
    for (int i = 0; i < count; i++) {
        pfd[i].fd = ctx->fds[i];
        pfd[i].events = (SHORT)((ctx->events[i] & 1 ? POLLRDNORM : 0) | (ctx->events[i] & 4 ? POLLWRNORM : 0));
        pfd[i].revents = 0;
        ud[i] = ctx->udata[i];
    }
    wing_ht_unlock(&ctx->lock);
    wing_ht_release(slot);

    int res = WSAPoll(pfd, (ULONG)count, timeout_ms);
    if (res < 0) {
        int err = WSAGetLastError();
        free(heap_pfd);
        free(heap_ud);
        return (err == WSAEINTR) ? -4 : -1;
    }
    if (res == 0) {
        free(heap_pfd);
        free(heap_ud);
        return 0;
    }

    int ready = 0;
    for (int i = 0; i < count && ready < limit; i++) {
        if (pfd[i].revents == 0) continue;
        if (out_fds.data != NULL && ready < (int)out_fds.len) out_fds.data[ready] = (int64_t)pfd[i].fd;
        if (out_udata.data != NULL && ready < (int)out_udata.len) out_udata.data[ready] = ud[i];
        if (has_events) {
            uint32_t mask = 0;
            if (pfd[i].revents & (POLLRDNORM | POLLRDBAND)) mask |= 1U;
            if (pfd[i].revents & POLLWRNORM) mask |= 2U;
            if (pfd[i].revents & (POLLERR | POLLNVAL)) mask |= 4U;
            if (pfd[i].revents & POLLHUP) mask |= 8U;
            out_events.data[ready] = mask;
        }
        ready++;
    }
    free(heap_pfd);
    free(heap_ud);
    return ready;
}

int32_t wing_epoll_wait(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata, int32_t timeout_ms) {
    wing_slice_u32 empty_ev = {NULL, 0};
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, empty_ev, 0, timeout_ms);
}

int32_t wing_epoll_wait_events(int64_t epfd, wing_slice_i64 out_fds, wing_slice_u64 out_udata,
                               wing_slice_u32 out_events, int32_t timeout_ms) {
    return wing_epoll_wait_impl(epfd, out_fds, out_udata, out_events, 1, timeout_ms);
}

void wing_epoll_close(int64_t epfd) {
    if (epfd <= 0) return;
    wing_hslot_t *slot = NULL;
    wing_poll_ctx_t *ctx = (wing_poll_ctx_t *)wing_ht_take_for_close(&g_win_poll_table, (uint64_t)epfd, &slot);
    if (!ctx) return;
    win_poll_ctx_free(ctx);
    wing_ht_finish_close(slot);
}

#endif

int64_t wing_online_cpu_count(void) {
#if defined(__linux__)
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int64_t)n : 0;
#elif defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (int64_t)si.dwNumberOfProcessors : 0;
#else
    return 0;
#endif
}

// Pins calling thread to the `(cpu_id % allowed_count)`-th allowed CPU in the current affinity mask.
// Uses dynamic CPU_ALLOC/CPU_FREE on Linux so cgroup/taskset masks and >1024 CPU hosts are respected.
int32_t wing_set_cpu_affinity(int64_t cpu_id) {
    if (cpu_id < 0) return -1;
#if defined(__linux__)
    long conf = sysconf(_SC_NPROCESSORS_CONF);
    if (conf <= 0) conf = sysconf(_SC_NPROCESSORS_ONLN);
    size_t ncpus = (conf > 1024) ? (size_t)conf : 1024U;
    cpu_set_t *allowed = NULL;
    size_t sz = 0;
    while (ncpus <= 65536U) {
        allowed = CPU_ALLOC(ncpus);
        if (!allowed) return -1;
        sz = CPU_ALLOC_SIZE(ncpus);
        CPU_ZERO_S(sz, allowed);
        if (sched_getaffinity(0, sz, allowed) == 0) break;
        int err = errno;
        CPU_FREE(allowed);
        allowed = NULL;
        if (err != EINVAL) return -1;
        ncpus *= 2U;
    }
    if (!allowed) return -1;

    int allowed_count = CPU_COUNT_S(sz, allowed);
    if (allowed_count <= 0) {
        CPU_FREE(allowed);
        return -1;
    }
    int pick_idx = (int)(cpu_id % (int64_t)allowed_count);
    int chosen_cpu = -1;
    int seen = 0;
    for (size_t i = 0; i < ncpus; i++) {
        if (CPU_ISSET_S(i, sz, allowed)) {
            if (seen == pick_idx) {
                chosen_cpu = (int)i;
                break;
            }
            seen++;
        }
    }
    CPU_FREE(allowed);
    if (chosen_cpu < 0) return -1;

    cpu_set_t *target = CPU_ALLOC(ncpus);
    if (!target) return -1;
    CPU_ZERO_S(sz, target);
    CPU_SET_S((size_t)chosen_cpu, sz, target);
    int rc = sched_setaffinity(0, sz, target);
    CPU_FREE(target);
    return rc == 0 ? 0 : -1;
#elif defined(_WIN32)
    DWORD_PTR proc_mask = 0;
    DWORD_PTR sys_mask = 0;
    if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0) {
        int allowed_count = 0;
        for (int i = 0; i < 64; i++) {
            if ((proc_mask & (((DWORD_PTR)1) << i)) != 0) allowed_count++;
        }
        int pick_idx = (int)(cpu_id % (int64_t)allowed_count);
        int seen = 0;
        for (int i = 0; i < 64; i++) {
            if ((proc_mask & (((DWORD_PTR)1) << i)) != 0) {
                if (seen == pick_idx) {
                    DWORD_PTR mask = ((DWORD_PTR)1) << i;
                    return SetThreadAffinityMask(GetCurrentThread(), mask) != 0 ? 0 : -1;
                }
                seen++;
            }
        }
    }
    if (cpu_id >= 64) return -1;
    DWORD_PTR mask = ((DWORD_PTR)1) << cpu_id;
    return SetThreadAffinityMask(GetCurrentThread(), mask) != 0 ? 0 : -1;
#else
    (void)cpu_id;
    return 0;
#endif
}

// Binds listener socket incoming queue to specific CPU core ID (or -1 to clear) via SO_INCOMING_CPU.
int32_t wing_tcp_set_incoming_cpu(int64_t sock_fd, int64_t cpu_id) {
    if (sock_fd <= 0 || cpu_id < -1 || cpu_id > (int64_t)INT_MAX) return -1;
#if defined(__linux__)
#ifndef SO_INCOMING_CPU
#define SO_INCOMING_CPU 49
#endif
    int cpu = (int)cpu_id;
    return setsockopt((int)sock_fd, SOL_SOCKET, SO_INCOMING_CPU, &cpu, sizeof(cpu)) == 0 ? 0 : -1;
#else
    (void)sock_fd;
    (void)cpu_id;
    return 0;
#endif
}

// Queries RLIMIT_NOFILE soft and hard limits on POSIX.
int32_t wing_nofile_limits(int64_t *out_soft, int64_t *out_hard) {
    if (out_soft) *out_soft = 0;
    if (out_hard) *out_hard = 0;
#if !defined(_WIN32)
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return -1;
    if (out_soft) {
        *out_soft = (rl.rlim_cur == RLIM_INFINITY || (uint64_t)rl.rlim_cur > (uint64_t)INT64_MAX)
                        ? INT64_MAX
                        : (int64_t)rl.rlim_cur;
    }
    if (out_hard) {
        *out_hard = (rl.rlim_max == RLIM_INFINITY || (uint64_t)rl.rlim_max > (uint64_t)INT64_MAX)
                        ? INT64_MAX
                        : (int64_t)rl.rlim_max;
    }
    return 0;
#else
    return -1;
#endif
}

// Raises RLIMIT_NOFILE soft limit (up to raise_nofile_max and hard limit) and pre-expands the kernel
// fdtable via F_DUPFD_CLOEXEC + close before worker threads spawn to avoid synchronize_rcu() accept stalls.
int64_t wing_fdtable_reserve(int32_t prealloc_fds, int64_t raise_nofile_max) {
#if !defined(_WIN32)
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return -1;

    if (raise_nofile_max > 0) {
        rlim_t want = (rlim_t)raise_nofile_max;
        rlim_t target_soft = rl.rlim_cur;
        if (rl.rlim_max == RLIM_INFINITY) {
            if (want > target_soft) target_soft = want;
        } else {
            rlim_t capped = want < rl.rlim_max ? want : rl.rlim_max;
            if (capped > target_soft) target_soft = capped;
        }
        if (target_soft > rl.rlim_cur) {
            struct rlimit nr;
            nr.rlim_cur = target_soft;
            nr.rlim_max = rl.rlim_max;
            if (setrlimit(RLIMIT_NOFILE, &nr) == 0) {
                rl.rlim_cur = target_soft;
            } else if (prealloc_fds > 0) {
                rlim_t fb = (rlim_t)prealloc_fds + 64U;
                if (rl.rlim_max != RLIM_INFINITY && fb > rl.rlim_max) fb = rl.rlim_max;
                if (fb > rl.rlim_cur) {
                    nr.rlim_cur = fb;
                    if (setrlimit(RLIMIT_NOFILE, &nr) == 0) {
                        rl.rlim_cur = fb;
                    }
                }
            }
        }
    }

    if (prealloc_fds <= 0) return 0;
    int64_t soft = (rl.rlim_cur == RLIM_INFINITY || (uint64_t)rl.rlim_cur > (uint64_t)INT32_MAX) ? (int64_t)INT32_MAX
                                                                                                 : (int64_t)rl.rlim_cur;
    if (soft <= 1) return 0;
    int64_t cap = (int64_t)prealloc_fds;
    if (cap > soft - 1) cap = soft - 1;
    int target_fd = (int)(cap - 1);

    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull < 0) return -1;
    int ok = 0;
    if (fcntl(target_fd, F_GETFD) >= 0) {
        ok = 1;
    } else {
#ifdef F_DUPFD_CLOEXEC
        int high_fd = fcntl(devnull, F_DUPFD_CLOEXEC, target_fd);
#else
        int high_fd = fcntl(devnull, F_DUPFD, target_fd);
#endif
        if (high_fd >= 0) {
            close(high_fd);
            ok = 1;
        }
    }
    close(devnull);
    return ok ? cap : -1;
#else
    (void)prealloc_fds;
    (void)raise_nofile_max;
    return 0;
#endif
}

// -----------------------------------------------------------------------------
// Layer 4 Cross-Platform UDP Datagram Operations (RFC 9000 QUIC / HTTP/3)
// -----------------------------------------------------------------------------

static int wing_sock_is_af_inet6(SOCKET s);

// Binds a UDP socket on IPv4 or IPv6 host:port (non-inheritable, SO_REUSEADDR, FD_CLOEXEC).
int64_t wing_udp_bind(wing_bytes_ro host, uint16_t port) {
    wing_tcp_init();

    char host_str[128];
    if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) {
        return -1;
    }
    wing_strip_brackets(host_str);

    int force_family = AF_INET;
    const char *norm_ip = host_str;
    if (strchr(host_str, ':') != NULL) {
        force_family = AF_INET6;
    } else if (strcmp(host_str, "0.0.0.0") == 0) {
        norm_ip = "";
    } else if (strcmp(host_str, "localhost") == 0) {
        norm_ip = "127.0.0.1";
    }

    struct sockaddr_storage ss;
    int family = AF_INET;
    int addr_len = 0;
    if (wing_parse_ip_sockaddr(norm_ip, port, force_family, &ss, &family, &addr_len) != 0) {
        return -1;
    }

    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        return -1;
    }
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_set_nosigpipe(s);
    wing_set_cloexec(s);
#ifdef _WIN32
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
#else
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
#if defined(SO_REUSEPORT)
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&opt, sizeof(opt));
#endif
#endif

    if (family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&ss;
        int is_wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) != 0;
        int v6only = is_wildcard_v6 ? 0 : 1;
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof(v6only));
    }

#ifdef _WIN32
    if (bind(s, (struct sockaddr *)&ss, addr_len) == SOCKET_ERROR) {
#else
    if (bind(s, (struct sockaddr *)&ss, (socklen_t)addr_len) == SOCKET_ERROR) {
#endif
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
}

// Sends a UDP datagram to IPv4 or IPv6 host:port (with v4-mapped mapping on AF_INET6 sockets).
int32_t wing_udp_sendto(int64_t sock_fd, wing_bytes_ro data, wing_bytes_ro host, uint16_t port) {
    if (sock_fd <= 0 || data.data == NULL || data.len < 0) {
        return -1;
    }
    SOCKET s = (SOCKET)sock_fd;

    char host_str[128];
    if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) {
        return -1;
    }
    wing_strip_brackets(host_str);

    int sock_v6 = wing_sock_is_af_inet6(s);
    const char *norm_ip = host_str;
    if (host_str[0] == '\0' || strcmp(host_str, "localhost") == 0) {
        norm_ip = sock_v6 ? "::1" : "127.0.0.1";
    }

    struct sockaddr_storage ss;
    int family = AF_INET;
    int ss_len = 0;
    if (wing_parse_ip_sockaddr(norm_ip, port, 0, &ss, &family, &ss_len) != 0) {
        struct addrinfo hints;
        struct addrinfo *res_info = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = sock_v6 ? AF_UNSPEC : AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(norm_ip, NULL, &hints, &res_info) != 0 || res_info == NULL) {
            return -1;
        }
        struct addrinfo *chosen = res_info;
        for (struct addrinfo *it = res_info; it != NULL; it = it->ai_next) {
            if ((sock_v6 && it->ai_family == AF_INET6) || (!sock_v6 && it->ai_family == AF_INET)) {
                chosen = it;
                break;
            }
        }
        if (chosen->ai_family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
            memcpy(s6, chosen->ai_addr, sizeof(*s6));
            s6->sin6_port = htons(port);
            family = AF_INET6;
            ss_len = (int)sizeof(*s6);
        } else if (chosen->ai_family == AF_INET) {
            struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
            memcpy(s4, chosen->ai_addr, sizeof(*s4));
            s4->sin_port = htons(port);
            family = AF_INET;
            ss_len = (int)sizeof(*s4);
        } else {
            freeaddrinfo(res_info);
            return -1;
        }
        freeaddrinfo(res_info);
    }

    if (family == AF_INET && sock_v6) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&ss;
        struct sockaddr_in6 mapped;
        memset(&mapped, 0, sizeof(mapped));
        mapped.sin6_family = AF_INET6;
        mapped.sin6_port = s4->sin_port;
        mapped.sin6_addr.s6_addr[10] = 0xFF;
        mapped.sin6_addr.s6_addr[11] = 0xFF;
        memcpy(&mapped.sin6_addr.s6_addr[12], &s4->sin_addr, 4);
        memcpy(&ss, &mapped, sizeof(mapped));
        ss_len = (int)sizeof(mapped);
    }

#ifdef _WIN32
    int res = sendto(s, (const char *)data.data, wing_clamp_win_len(data.len), 0, (struct sockaddr *)&ss, ss_len);
    return (int32_t)res;
#else
    ssize_t res = 0;
    do {
        res = sendto(s, data.data, (size_t)data.len, MSG_NOSIGNAL, (struct sockaddr *)&ss, (socklen_t)ss_len);
    } while (res < 0 && errno == EINTR);
    return res > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)res;
#endif
}

// Receives a UDP datagram (IPv4 or IPv6) with timeout. Returns bytes read, -2 on timeout/WouldBlock, or -1 on error.
// Writes `peer_ip4` in host byte order (e.g. 0x7F000001 for 127.0.0.1).
int32_t wing_udp_recvfrom(int64_t sock_fd, wing_bytes_rw buf, uint32_t timeout_ms, uint32_t *peer_ip4,
                          uint16_t *peer_port) {
    if (sock_fd <= 0 || buf.data == NULL || buf.len <= 0) {
        return -1;
    }
    SOCKET s = (SOCKET)sock_fd;

    if (timeout_ms > 0) {
        int sel = wing_wait_fd(s, 0, timeout_ms);
        if (sel == 0) {
            return -2; // Timeout
        }
        if (sel < 0) {
            return -1;
        }
    }

    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
#ifdef _WIN32
    int addr_len = (int)sizeof(peer_ss);
    int res = recvfrom(s, (char *)buf.data, wing_clamp_win_len(buf.len), 0, (struct sockaddr *)&peer_ss, &addr_len);
    if (res < 0) {
        return (WSAGetLastError() == WSAEWOULDBLOCK) ? -2 : -1;
    }
#else
    socklen_t addr_len = (socklen_t)sizeof(peer_ss);
    ssize_t res = 0;
    size_t req_len = buf.len > (int64_t)INT32_MAX ? (size_t)INT32_MAX : (size_t)buf.len;
    do {
        res = recvfrom(s, (char *)buf.data, req_len, 0, (struct sockaddr *)&peer_ss, &addr_len);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
#endif
    if (peer_ss.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&peer_ss;
        if (peer_port) *peer_port = ntohs(s4->sin_port);
        if (peer_ip4) *peer_ip4 = ntohl(s4->sin_addr.s_addr);
    } else if (peer_ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&peer_ss;
        if (peer_port) *peer_port = ntohs(s6->sin6_port);
        if (peer_ip4) {
            if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
                uint32_t ip4_net = 0;
                memcpy(&ip4_net, &s6->sin6_addr.s6_addr[12], 4);
                *peer_ip4 = ntohl(ip4_net);
            } else {
                *peer_ip4 = 0;
            }
        }
    }
    return (int32_t)res;
}

int32_t wing_udp_set_ecn(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
    SOCKET s = (SOCKET)sock_fd;
    int v = enable ? 1 : 0;
    int ok_any = 0;
#ifdef IP_RECVTOS
    if (setsockopt(s, IPPROTO_IP, IP_RECVTOS, (const char *)&v, sizeof(v)) == 0) ok_any = 1;
#endif
    if (wing_sock_is_af_inet6(s)) {
#ifdef IPV6_RECVTCLASS
        if (setsockopt(s, IPPROTO_IPV6, IPV6_RECVTCLASS, (const char *)&v, sizeof(v)) == 0) ok_any = 1;
#endif
    }
    return ok_any ? 0 : -1;
}

int32_t wing_udp_set_pktinfo(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
    SOCKET s = (SOCKET)sock_fd;
    int v = enable ? 1 : 0;
    int ok_any = 0;
#ifdef IP_PKTINFO
    if (setsockopt(s, IPPROTO_IP, IP_PKTINFO, (const char *)&v, sizeof(v)) == 0) ok_any = 1;
#elif defined(IP_RECVDSTADDR)
    if (setsockopt(s, IPPROTO_IP, IP_RECVDSTADDR, (const char *)&v, sizeof(v)) == 0) ok_any = 1;
#endif
    if (wing_sock_is_af_inet6(s)) {
#ifdef IPV6_RECVPKTINFO
        if (setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, (const char *)&v, sizeof(v)) == 0) ok_any = 1;
#endif
    }
    return ok_any ? 0 : -1;
}

int32_t wing_udp_set_gso(int64_t sock_fd, int32_t segment_size) {
    if (sock_fd <= 0 || segment_size < 0 || segment_size > 65535) return -22;
#if defined(__linux__)
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
    int val = (int)segment_size;
    return setsockopt((int)sock_fd, SOL_UDP, UDP_SEGMENT, &val, sizeof(val)) == 0 ? 0 : -errno;
#else
    (void)segment_size;
    return -38;
#endif
}

int32_t wing_udp_set_gro(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -22;
    /* Single-datagram receive APIs cannot preserve UDP_GRO segment boundaries. */
    if (enable) return -38;
#if defined(__linux__)
    int val = 0;
    return setsockopt((int)sock_fd, SOL_UDP, UDP_GRO, &val, sizeof(val)) == 0 ? 0 : -errno;
#else
    return -38;
#endif
}

// Enables or disables Linux UDP_GRO for callers consuming UDP_GRO cmsg via wing_udp_recvmmsg_dual.
int32_t wing_udp_set_gro_batch(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -22;
#if defined(__linux__)
    int val = enable ? 1 : 0;
    return setsockopt((int)sock_fd, SOL_UDP, UDP_GRO, &val, sizeof(val)) == 0 ? 0 : -errno;
#else
    (void)enable;
    return -38;
#endif
}

int32_t wing_udp_recvfrom_meta(int64_t sock_fd, wing_bytes_rw out_buf, wing_bytes_rw out_peer_ip,
                               int32_t *out_peer_ip_len, uint16_t *out_peer_port, int32_t *out_ecn,
                               wing_bytes_rw out_local_ip, int32_t *out_local_ip_len) {
    if (out_peer_ip_len) *out_peer_ip_len = 0;
    if (out_peer_port) *out_peer_port = 0;
    if (out_ecn) *out_ecn = 0;
    if (out_local_ip_len) *out_local_ip_len = 0;
    if (sock_fd <= 0 || out_buf.data == NULL || out_buf.len <= 0) return -1;

#if defined(_WIN32)
    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
    int addr_len = (int)sizeof(peer_ss);
    int got = recvfrom((SOCKET)sock_fd, (char *)out_buf.data, wing_clamp_win_len(out_buf.len), 0,
                       (struct sockaddr *)&peer_ss, &addr_len);
    if (got < 0) {
        return (WSAGetLastError() == WSAEWOULDBLOCK) ? -2 : -1;
    }
    if (out_peer_ip.data != NULL && out_peer_ip.len > 0) {
        int32_t plen = wing_format_sockaddr_ip_port(&peer_ss, out_peer_ip, out_peer_port);
        if (out_peer_ip_len && plen > 0) *out_peer_ip_len = plen;
    }
    if (out_local_ip.data != NULL && out_local_ip.len > 0) {
        struct sockaddr_storage local_ss;
        memset(&local_ss, 0, sizeof(local_ss));
        int local_len = (int)sizeof(local_ss);
        if (getsockname((SOCKET)sock_fd, (struct sockaddr *)&local_ss, &local_len) == 0) {
            int32_t llen = wing_format_sockaddr_ip_port(&local_ss, out_local_ip, NULL);
            if (out_local_ip_len && llen > 0) *out_local_ip_len = llen;
        }
    }
    return (int32_t)got;
#else
    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
    struct iovec iov;
    iov.iov_base = out_buf.data;
    iov.iov_len = (size_t)out_buf.len;
    char ctrl_buf[256];
    memset(ctrl_buf, 0, sizeof(ctrl_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer_ss;
    msg.msg_namelen = (socklen_t)sizeof(peer_ss);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf;
    msg.msg_controllen = sizeof(ctrl_buf);

    ssize_t got = 0;
    do {
        got = recvmsg((int)sock_fd, &msg, 0);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    if (out_peer_ip.data != NULL && out_peer_ip.len > 0) {
        int32_t plen = wing_format_sockaddr_ip_port(&peer_ss, out_peer_ip, out_peer_port);
        if (out_peer_ip_len && plen > 0) *out_peer_ip_len = plen;
    }
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP) {
#ifdef IP_TOS
            if ((cm->cmsg_type == IP_TOS
#ifdef IP_RECVTOS
                 || cm->cmsg_type == IP_RECVTOS
#endif
                 ) &&
                cm->cmsg_len >= CMSG_LEN(sizeof(uint8_t)) && out_ecn != NULL) {
                *out_ecn = (int32_t)(*(const uint8_t *)CMSG_DATA(cm) & 0x03);
            }
#endif
#ifdef IP_PKTINFO
            if (cm->cmsg_type == IP_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo)) &&
                out_local_ip.data != NULL && out_local_ip.len > 0) {
                const struct in_pktinfo *pi = (const struct in_pktinfo *)CMSG_DATA(cm);
                struct sockaddr_storage lss;
                memset(&lss, 0, sizeof(lss));
                struct sockaddr_in *ls4 = (struct sockaddr_in *)&lss;
                ls4->sin_family = AF_INET;
                ls4->sin_addr = pi->ipi_addr;
                int32_t llen = wing_format_sockaddr_ip_port(&lss, out_local_ip, NULL);
                if (out_local_ip_len && llen > 0) *out_local_ip_len = llen;
            }
#endif
        } else if (cm->cmsg_level == IPPROTO_IPV6) {
#ifdef IPV6_TCLASS
            if (cm->cmsg_type == IPV6_TCLASS && cm->cmsg_len >= CMSG_LEN(sizeof(int)) && out_ecn != NULL) {
                int tc = *(const int *)CMSG_DATA(cm);
                *out_ecn = tc & 0x03;
            }
#endif
#ifdef IPV6_PKTINFO
            if (cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo)) &&
                out_local_ip.data != NULL && out_local_ip.len > 0) {
                const struct in6_pktinfo *pi6 = (const struct in6_pktinfo *)CMSG_DATA(cm);
                struct sockaddr_storage lss;
                memset(&lss, 0, sizeof(lss));
                struct sockaddr_in6 *ls6 = (struct sockaddr_in6 *)&lss;
                ls6->sin6_family = AF_INET6;
                ls6->sin6_addr = pi6->ipi6_addr;
                int32_t llen = wing_format_sockaddr_ip_port(&lss, out_local_ip, NULL);
                if (out_local_ip_len && llen > 0) *out_local_ip_len = llen;
            }
#endif
        }
    }
    return got > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)got;
#endif
}

// Sends a UDP datagram directly to remote IPv4 (host byte order, e.g. 0x7F000001) and port.
int32_t wing_udp_sendto_ip4(int64_t sock_fd, wing_bytes_ro data, uint32_t peer_ip4, uint16_t peer_port) {
    if (sock_fd <= 0 || data.data == NULL || data.len < 0) {
        return -1;
    }
    SOCKET s = (SOCKET)sock_fd;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer_port);
    addr.sin_addr.s_addr = htonl(peer_ip4);

#ifdef _WIN32
    int res = sendto(s, (const char *)data.data, wing_clamp_win_len(data.len), 0, (struct sockaddr *)&addr,
                     (int)sizeof(addr));
    if (res < 0 && WSAGetLastError() == WSAEWOULDBLOCK) return -2;
    return (int32_t)res;
#else
    ssize_t res = 0;
    do {
        res = sendto(s, (const char *)data.data, (size_t)data.len, MSG_NOSIGNAL, (struct sockaddr *)&addr,
                     (socklen_t)sizeof(addr));
    } while (res < 0 && errno == EINTR);
    if (res < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
    return res > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)res;
#endif
}

// Batched UDP datagram transmission (sendmmsg on Linux, sendto loop fallback on Windows/POSIX).
// Expects `ips` in host byte order (matching net/udp.goose). Amortizes up to 32 packets per call.
int32_t wing_udp_sendmmsg(int64_t sock_fd, wing_bytes_ro payloads, wing_slice_i32_ro lengths, wing_slice_u32_ro ips,
                          wing_slice_u16_ro ports, int32_t count) {
    if (sock_fd < 0 || count <= 0 || count > 32) return -1;
    if (payloads.data == NULL || lengths.data == NULL || ips.data == NULL || ports.data == NULL) return -1;
    if (lengths.len < count || ips.len < count || ports.len < count) return -1;
    if (sock_fd == 0) {
        return count;
    }
#if defined(__linux__)
    struct mmsghdr msgs[32];
    struct iovec iovecs[32];
    struct sockaddr_in addrs[32];
    memset(msgs, 0, sizeof(msgs));
    memset(iovecs, 0, sizeof(iovecs));
    memset(addrs, 0, sizeof(addrs));
    for (int32_t i = 0; i < count; i++) {
        int64_t offset = (int64_t)i * 1472;
        int32_t pkt_len = lengths.data[i];
        if (pkt_len < 0 || pkt_len > 1472 || offset + pkt_len > payloads.len) return -1;
        addrs[i].sin_family = AF_INET;
        addrs[i].sin_port = htons(ports.data[i]);
        addrs[i].sin_addr.s_addr = htonl(ips.data[i]);
        iovecs[i].iov_base = (void *)(payloads.data + offset);
        iovecs[i].iov_len = (size_t)pkt_len;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_in);
        msgs[i].msg_hdr.msg_iov = &iovecs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    int res = 0;
    do {
        res = sendmmsg((int)sock_fd, msgs, (unsigned int)count, MSG_NOSIGNAL);
    } while (res < 0 && errno == EINTR);
    return res >= 0 ? (int32_t)res : -1;
#else
    (void)sock_fd;
    (void)payloads;
    (void)lengths;
    (void)ips;
    (void)ports;
    (void)count;
    return -38;
#endif
}

// Batched UDP datagram reception (recvmmsg on Linux; net/udp.goose handles non-Linux fallback).
// Populates `ips` in host byte order (e.g. 0x7F000001).
int32_t wing_udp_recvmmsg(int64_t sock_fd, wing_bytes_rw payloads, wing_slice_i32 lengths, wing_slice_u32 ips,
                          wing_slice_u16 ports, int32_t max_count, uint32_t timeout_ms) {
    if (sock_fd < 0 || max_count <= 0 || max_count > 32) return -1;
    if (payloads.data == NULL || lengths.data == NULL || ips.data == NULL || ports.data == NULL) return -1;
    if (lengths.len < max_count || ips.len < max_count || ports.len < max_count) return -1;
    if (sock_fd == 0) {
        return 0;
    }
#if defined(__linux__)
    struct mmsghdr msgs[32];
    struct iovec iovecs[32];
    struct sockaddr_in addrs[32];
    memset(msgs, 0, sizeof(msgs));
    memset(iovecs, 0, sizeof(iovecs));
    memset(addrs, 0, sizeof(addrs));
    for (int32_t i = 0; i < max_count; i++) {
        int64_t offset = (int64_t)i * 1472;
        if (offset + 1472 > payloads.len) return -1;
        iovecs[i].iov_base = (void *)(payloads.data + offset);
        iovecs[i].iov_len = 1472;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_in);
        msgs[i].msg_hdr.msg_iov = &iovecs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    if (timeout_ms > 0) {
        int ms = timeout_ms > 2147483647U ? 2147483647 : (int)timeout_ms;
        struct pollfd pfd;
        pfd.fd = (int)sock_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = 0;
        do {
            pr = poll(&pfd, 1, ms);
        } while (pr < 0 && errno == EINTR && !g_wing_stop_requested);
        if (pr == 0 || (pr < 0 && errno == EINTR)) return 0;
        if (pr < 0) return -1;
    }
    int res = 0;
    do {
        res = recvmmsg((int)sock_fd, msgs, (unsigned int)max_count, MSG_DONTWAIT, NULL);
    } while (res < 0 && errno == EINTR && !g_wing_stop_requested);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }
    for (int i = 0; i < res; i++) {
        lengths.data[i] = (int32_t)msgs[i].msg_len;
        ips.data[i] = ntohl(addrs[i].sin_addr.s_addr);
        ports.data[i] = ntohs(addrs[i].sin_port);
    }
    return (int32_t)res;
#else
    (void)timeout_ms;
    return -38;
#endif
}

static int32_t wing_sockaddr_to_bin(const struct sockaddr_storage *ss, uint8_t out_ip[16], uint16_t *out_port);
static int wing_bin_to_sockaddr(const uint8_t ip16[16], uint8_t family, uint16_t port, int sock_is_v6,
                                struct sockaddr_storage *out_ss, int *out_family, int *out_len);

// Caller-buffered dual-stack batched UDP send (sendmmsg + per-msg UDP_SEGMENT cmsg on Linux).
int32_t wing_udp_sendmmsg_dual(int64_t sock_fd, wing_bytes_ro payloads, wing_slice_i32_ro offsets,
                               wing_slice_i32_ro lengths, wing_bytes_ro ips_flat, wing_bytes_ro families,
                               wing_slice_u16_ro ports, wing_slice_u16_ro gso_sizes, int32_t count) {
    if (sock_fd <= 0 || count <= 0 || count > 64) return -1;
    if (!payloads.data || !offsets.data || !lengths.data || !ips_flat.data || !families.data || !ports.data) {
        return -1;
    }
    if (offsets.len < count || lengths.len < count || ips_flat.len < (int64_t)count * 16 || families.len < count ||
        ports.len < count) {
        return -1;
    }
    if (gso_sizes.data != NULL && gso_sizes.len < count) return -1;

    int sock_is_v6 = wing_sock_is_af_inet6((SOCKET)sock_fd);
#if defined(__linux__)
    struct mmsghdr msgs[64];
    struct iovec iovecs[64];
    struct sockaddr_storage addrs[64];
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(uint16_t))];
    } ctrls[64];
    memset(msgs, 0, (size_t)count * sizeof(msgs[0]));
    memset(iovecs, 0, (size_t)count * sizeof(iovecs[0]));

    for (int32_t i = 0; i < count; i++) {
        int32_t off = offsets.data[i];
        int32_t len = lengths.data[i];
        if (off < 0 || len < 0 || (int64_t)off + (int64_t)len > payloads.len) return -1;
        int fam = 0;
        int alen = 0;
        if (wing_bin_to_sockaddr(ips_flat.data + (int64_t)i * 16, families.data[i], ports.data[i], sock_is_v6,
                                 &addrs[i], &fam, &alen) != 0) {
            return -1;
        }
        iovecs[i].iov_base = (void *)(payloads.data + off);
        iovecs[i].iov_len = (size_t)len;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = (socklen_t)alen;
        msgs[i].msg_hdr.msg_iov = &iovecs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        uint16_t gso = (gso_sizes.data != NULL) ? gso_sizes.data[i] : 0;
        if (gso > 0) {
            memset(ctrls[i].buf, 0, sizeof(ctrls[i].buf));
            msgs[i].msg_hdr.msg_control = ctrls[i].buf;
            msgs[i].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msgs[i].msg_hdr);
            cm->cmsg_level = SOL_UDP;
            cm->cmsg_type = UDP_SEGMENT;
            cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
            memcpy(CMSG_DATA(cm), &gso, sizeof(gso));
        }
    }
    int res = 0;
    do {
        res = sendmmsg((int)sock_fd, msgs, (unsigned int)count, MSG_NOSIGNAL);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
    return (int32_t)res;
#else
    int32_t sent_msgs = 0;
    for (int32_t i = 0; i < count; i++) {
        int32_t off = offsets.data[i];
        int32_t len = lengths.data[i];
        if (off < 0 || len < 0 || (int64_t)off + (int64_t)len > payloads.len) return sent_msgs > 0 ? sent_msgs : -1;
        struct sockaddr_storage ss;
        int fam = 0;
        int alen = 0;
        if (wing_bin_to_sockaddr(ips_flat.data + (int64_t)i * 16, families.data[i], ports.data[i], sock_is_v6, &ss,
                                 &fam, &alen) != 0) {
            return sent_msgs > 0 ? sent_msgs : -1;
        }
        uint16_t gso = (gso_sizes.data != NULL) ? gso_sizes.data[i] : 0;
        int32_t pos = 0;
        int32_t step = (gso > 0 && (int32_t)gso < len) ? (int32_t)gso : len;
        do {
            int32_t chunk = (len - pos > step) ? step : (len - pos);
#ifdef _WIN32
            int r = sendto((SOCKET)sock_fd, (const char *)(payloads.data + off + pos), chunk, 0, (struct sockaddr *)&ss,
                           alen);
            if (r < 0) {
                if (WSAGetLastError() == WSAEWOULDBLOCK) return sent_msgs > 0 ? sent_msgs : -2;
                return sent_msgs > 0 ? sent_msgs : -1;
            }
#else
            ssize_t r = 0;
            do {
                r = sendto((int)sock_fd, payloads.data + off + pos, (size_t)chunk, MSG_NOSIGNAL, (struct sockaddr *)&ss,
                           (socklen_t)alen);
            } while (r < 0 && errno == EINTR);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return sent_msgs > 0 ? sent_msgs : -2;
                return sent_msgs > 0 ? sent_msgs : -1;
            }
#endif
            pos += chunk;
        } while (pos < len);
        sent_msgs++;
    }
    return sent_msgs;
#endif
}

// Caller-buffered dual-stack batched UDP receive (recvmmsg + MSG_TRUNC + UDP_GRO cmsg on Linux).
// `out_flags[i]` bit 0 is set when the kernel flagged MSG_TRUNC.
int32_t wing_udp_recvmmsg_dual(int64_t sock_fd, wing_bytes_rw payloads, int32_t stride, wing_slice_i32 out_lengths,
                               wing_bytes_rw out_ips_flat, wing_bytes_rw out_families, wing_slice_u16 out_ports,
                               wing_slice_u16 out_gro_sizes, wing_slice_u32 out_flags, int32_t max_count,
                               uint32_t timeout_ms) {
    if (sock_fd <= 0 || stride <= 0 || max_count <= 0 || max_count > 64) return -1;
    if (!payloads.data || !out_lengths.data || !out_ips_flat.data || !out_families.data || !out_ports.data ||
        !out_gro_sizes.data || !out_flags.data) {
        return -1;
    }
    if ((int64_t)max_count * (int64_t)stride > payloads.len || out_lengths.len < max_count ||
        out_ips_flat.len < (int64_t)max_count * 16 || out_families.len < max_count || out_ports.len < max_count ||
        out_gro_sizes.len < max_count || out_flags.len < max_count) {
        return -1;
    }

#if defined(__linux__)
    if (timeout_ms > 0) {
        int ms = timeout_ms > 2147483647U ? 2147483647 : (int)timeout_ms;
        struct pollfd pfd;
        pfd.fd = (int)sock_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = 0;
        do {
            pr = poll(&pfd, 1, ms);
        } while (pr < 0 && errno == EINTR && !g_wing_stop_requested);
        if (pr == 0 || (pr < 0 && errno == EINTR)) return 0;
        if (pr < 0) return -1;
    }

    struct mmsghdr msgs[64];
    struct iovec iovecs[64];
    struct sockaddr_storage addrs[64];
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(uint16_t)) + 32];
    } ctrls[64];
    memset(msgs, 0, (size_t)max_count * sizeof(msgs[0]));
    memset(iovecs, 0, (size_t)max_count * sizeof(iovecs[0]));

    for (int32_t i = 0; i < max_count; i++) {
        iovecs[i].iov_base = (void *)(payloads.data + (int64_t)i * (int64_t)stride);
        iovecs[i].iov_len = (size_t)stride;
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(addrs[i]);
        msgs[i].msg_hdr.msg_iov = &iovecs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_control = ctrls[i].buf;
        msgs[i].msg_hdr.msg_controllen = sizeof(ctrls[i].buf);
    }

    int res = 0;
    do {
        res = recvmmsg((int)sock_fd, msgs, (unsigned int)max_count, MSG_DONTWAIT | MSG_TRUNC, NULL);
    } while (res < 0 && errno == EINTR && !g_wing_stop_requested);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }

    for (int i = 0; i < res; i++) {
        out_lengths.data[i] = (int32_t)msgs[i].msg_len;
        out_flags.data[i] = (msgs[i].msg_hdr.msg_flags & MSG_TRUNC) ? 1U : 0U;
        out_gro_sizes.data[i] = 0;
        uint16_t pport = 0;
        int32_t fam = wing_sockaddr_to_bin(&addrs[i], out_ips_flat.data + (int64_t)i * 16, &pport);
        out_families.data[i] = fam > 0 ? (uint8_t)fam : 0;
        out_ports.data[i] = pport;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msgs[i].msg_hdr); cm != NULL; cm = CMSG_NXTHDR(&msgs[i].msg_hdr, cm)) {
            if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_GRO && cm->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
                uint16_t gro_seg = 0;
                memcpy(&gro_seg, CMSG_DATA(cm), sizeof(gro_seg));
                out_gro_sizes.data[i] = gro_seg;
            }
        }
    }
    return (int32_t)res;
#else
    if (timeout_ms > 0) {
        int sel = wing_wait_fd((SOCKET)sock_fd, 0, timeout_ms);
        if (sel == 0) return 0;
        if (sel < 0) return -1;
    }
    int32_t got_msgs = 0;
    for (int32_t i = 0; i < max_count; i++) {
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        out_gro_sizes.data[i] = 0;
        out_flags.data[i] = 0;
#ifdef _WIN32
        int slen = (int)sizeof(ss);
        int r = recvfrom((SOCKET)sock_fd, (char *)(payloads.data + (int64_t)i * (int64_t)stride), stride, 0,
                         (struct sockaddr *)&ss, &slen);
        if (r < 0) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) break;
            if (err == WSAEMSGSIZE) {
                out_lengths.data[i] = stride;
                out_flags.data[i] = 1U;
            } else {
                return got_msgs > 0 ? got_msgs : -1;
            }
        } else {
            out_lengths.data[i] = (int32_t)r;
        }
#else
        struct iovec iov;
        iov.iov_base = (void *)(payloads.data + (int64_t)i * (int64_t)stride);
        iov.iov_len = (size_t)stride;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &ss;
        msg.msg_namelen = (socklen_t)sizeof(ss);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t r = 0;
        do {
            r = recvmsg((int)sock_fd, &msg, MSG_DONTWAIT);
        } while (r < 0 && errno == EINTR);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return got_msgs > 0 ? got_msgs : -1;
        }
        out_lengths.data[i] = r > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)r;
        if ((msg.msg_flags & MSG_TRUNC) != 0) out_flags.data[i] = 1U;
#endif
        uint16_t pport = 0;
        int32_t fam = wing_sockaddr_to_bin(&ss, out_ips_flat.data + (int64_t)i * 16, &pport);
        out_families.data[i] = fam > 0 ? (uint8_t)fam : 0;
        out_ports.data[i] = pport;
        got_msgs++;
    }
    return got_msgs;
#endif
}

// ---- Dual-Stack Proxy TCP, Pipe Splice, Local IPs, Dual-Stack UDP, and FS ----

static void wing_prepare_nonblocking_cloexec(SOCKET s) {
    wing_set_nosigpipe(s);
#ifdef _WIN32
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
#else
    int fd_flags = fcntl(s, F_GETFD, 0);
    if (fd_flags >= 0) {
        fcntl(s, F_SETFD, fd_flags | FD_CLOEXEC);
    }
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) {
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
    }
#endif
}

static int wing_parse_ip_sockaddr(const char *ip_str, uint16_t port, int force_family, struct sockaddr_storage *out_ss,
                                  int *out_family, int *out_len) {
    memset(out_ss, 0, sizeof(*out_ss));
    if (ip_str[0] == '\0') {
        if (force_family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out_ss;
            s6->sin6_family = AF_INET6;
            s6->sin6_port = htons(port);
            s6->sin6_addr = in6addr_any;
            *out_family = AF_INET6;
            *out_len = (int)sizeof(*s6);
            return 0;
        }
        struct sockaddr_in *s4 = (struct sockaddr_in *)out_ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr.s_addr = htonl(INADDR_ANY);
        *out_family = AF_INET;
        *out_len = (int)sizeof(*s4);
        return 0;
    }

    struct in_addr a4;
    if ((force_family == 0 || force_family == AF_INET) && inet_pton(AF_INET, ip_str, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)out_ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = a4;
        *out_family = AF_INET;
        *out_len = (int)sizeof(*s4);
        return 0;
    }

    struct in6_addr a6;
    if ((force_family == 0 || force_family == AF_INET6) && inet_pton(AF_INET6, ip_str, &a6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out_ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = a6;
        *out_family = AF_INET6;
        *out_len = (int)sizeof(*s6);
        return 0;
    }
    return -1;
}

static int32_t wing_format_sockaddr_ip_port(const struct sockaddr_storage *ss, wing_bytes_rw out_ip,
                                            uint16_t *out_port) {
    char buf[INET6_ADDRSTRLEN];
    buf[0] = '\0';
    uint16_t port = 0;

    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        if (inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf)) == NULL) return -1;
        port = ntohs(s4->sin_port);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            struct in_addr mapped;
            memcpy(&mapped, &s6->sin6_addr.s6_addr[12], 4);
            if (inet_ntop(AF_INET, &mapped, buf, sizeof(buf)) == NULL) return -1;
        } else if (inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf)) == NULL) {
            return -1;
        }
        port = ntohs(s6->sin6_port);
    } else {
        return -1;
    }

    if (out_port != NULL) *out_port = port;
    int64_t len = (int64_t)strlen(buf);
    if (out_ip.data == NULL || out_ip.len <= 0 || len > out_ip.len) return -1;
    memcpy(out_ip.data, buf, (size_t)len);
    return (int32_t)len;
}

static int wing_last_sock_err(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int32_t wing_sockaddr_to_bin(const struct sockaddr_storage *ss, uint8_t out_ip[16], uint16_t *out_port) {
    memset(out_ip, 0, 16);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        memcpy(out_ip, &s4->sin_addr, 4);
        if (out_port) *out_port = ntohs(s4->sin_port);
        return 4;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        if (out_port) *out_port = ntohs(s6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            memcpy(out_ip, &s6->sin6_addr.s6_addr[12], 4);
            return 4;
        }
        memcpy(out_ip, &s6->sin6_addr, 16);
        return 6;
    }
    return -1;
}

static int wing_bin_to_sockaddr(const uint8_t ip16[16], uint8_t family, uint16_t port, int sock_is_v6,
                                struct sockaddr_storage *out_ss, int *out_family, int *out_len) {
    memset(out_ss, 0, sizeof(*out_ss));
    if (family == 4) {
        if (sock_is_v6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out_ss;
            s6->sin6_family = AF_INET6;
            s6->sin6_port = htons(port);
            s6->sin6_addr.s6_addr[10] = 0xFF;
            s6->sin6_addr.s6_addr[11] = 0xFF;
            memcpy(&s6->sin6_addr.s6_addr[12], ip16, 4);
            *out_family = AF_INET6;
            *out_len = (int)sizeof(*s6);
            return 0;
        }
        struct sockaddr_in *s4 = (struct sockaddr_in *)out_ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, ip16, 4);
        *out_family = AF_INET;
        *out_len = (int)sizeof(*s4);
        return 0;
    }
    if (family == 6) {
        if (!sock_is_v6) return -1;
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out_ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, ip16, 16);
        *out_family = AF_INET6;
        *out_len = (int)sizeof(*s6);
        return 0;
    }
    return -1;
}

static int32_t wing_map_connect_errno(int err) {
    if (err == 0) return 0;
#ifdef _WIN32
    if (err == WSAECONNREFUSED) return 1;
    if (err == WSAENETUNREACH || err == WSAEHOSTUNREACH) return 2;
    if (err == WSAETIMEDOUT) return 3;
    if (err == WSAEADDRNOTAVAIL) return 4;
    if (err == WSAEMFILE || err == WSAENOBUFS || err == WSA_NOT_ENOUGH_MEMORY) return 5;
#else
    if (err == ECONNREFUSED) return 1;
    if (err == ENETUNREACH || err == EHOSTUNREACH) return 2;
    if (err == ETIMEDOUT) return 3;
    if (err == EADDRNOTAVAIL) return 4;
    if (err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM) return 5;
#endif
    return -1;
}

int64_t wing_tcp_listen_dual(wing_bytes_ro host, uint16_t port, int32_t backlog, int32_t flags) {
    if (wing_tcp_init() != 0) return -1;

    char host_str[128];
    if (slice_to_cstr(host, host_str, sizeof(host_str)) != 0) {
        return -1;
    }

    int force_family = ((flags & 2) != 0 || (flags & 4) != 0) ? AF_INET6 : 0;
    if (host_str[0] != '\0') {
        force_family = (strchr(host_str, ':') != NULL) ? AF_INET6 : AF_INET;
    }

    struct sockaddr_storage ss;
    int family = AF_INET;
    int addr_len = 0;
    if (wing_parse_ip_sockaddr(host_str, port, force_family, &ss, &family, &addr_len) != 0) return -1;

#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    SOCKET s = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#else
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_prepare_nonblocking_cloexec(s);
#endif

    int opt = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&opt, sizeof(opt));
#endif
#endif

    if (family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&ss;
        int is_wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) != 0;
        int v6only = ((flags & 4) != 0 || !is_wildcard_v6) ? 1 : 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof(v6only)) == SOCKET_ERROR) {
            wing_close_preserve_errno(s);
            return -1;
        }
    }

    if ((flags & 16) != 0) {
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&opt, sizeof(opt));
    }
#ifdef __linux__
    if ((flags & 8) != 0) {
#ifdef TCP_DEFER_ACCEPT
        int def_sec = 1;
        (void)setsockopt(s, IPPROTO_TCP, TCP_DEFER_ACCEPT, &def_sec, sizeof(def_sec));
#endif
    }
    if (flags & 1) {
        int transp = 1;
        int rc_t = (family == AF_INET6) ? setsockopt(s, IPPROTO_IPV6, IPV6_TRANSPARENT, &transp, sizeof(transp))
                                        : setsockopt(s, IPPROTO_IP, IP_TRANSPARENT, &transp, sizeof(transp));
        if (rc_t != 0) {
            wing_close_preserve_errno(s);
            return -1;
        }
    }
#endif

#ifdef _WIN32
    if (bind(s, (struct sockaddr *)&ss, addr_len) != 0) {
#else
    if (bind(s, (struct sockaddr *)&ss, (socklen_t)addr_len) != 0) {
#endif
        wing_close_preserve_errno(s);
        return -1;
    }

    if (listen(s, backlog > 0 ? backlog : 512) != 0) {
        wing_close_preserve_errno(s);
        return -1;
    }

    return (int64_t)s;
}

static int wing_fetch_accepted_dst(SOCKET c, int peer_family, int32_t mode_flags, struct sockaddr_storage *dst_ss) {
    memset(dst_ss, 0, sizeof(*dst_ss));
#ifdef __linux__
    if (mode_flags == 2) {
        socklen_t dlen = (socklen_t)sizeof(*dst_ss);
        if (peer_family == AF_INET6) {
            return getsockopt(c, IPPROTO_IPV6, IP6T_SO_ORIGINAL_DST, dst_ss, &dlen) == 0 ? 0 : -1;
        }
        return getsockopt(c, IPPROTO_IP, SO_ORIGINAL_DST, dst_ss, &dlen) == 0 ? 0 : -1;
    }
#else
    (void)peer_family;
    (void)mode_flags;
#endif
#ifdef _WIN32
    int dlen = (int)sizeof(*dst_ss);
#else
    socklen_t dlen = (socklen_t)sizeof(*dst_ss);
#endif
    return getsockname(c, (struct sockaddr *)dst_ss, &dlen) == 0 ? 0 : -1;
}

int64_t wing_tcp_accept_info(int64_t listener_fd, int32_t mode_flags, wing_bytes_rw out_peer_ip,
                             int32_t *out_peer_ip_len, uint16_t *out_peer_port, wing_bytes_rw out_dst_ip,
                             int32_t *out_dst_ip_len, uint16_t *out_dst_port) {
    if (listener_fd <= 0) return -2;
    if (out_peer_ip_len) *out_peer_ip_len = 0;
    if (out_dst_ip_len) *out_dst_ip_len = 0;
    if (out_peer_port) *out_peer_port = 0;
    if (out_dst_port) *out_dst_port = 0;

    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
#ifdef _WIN32
    int peer_len = (int)sizeof(peer_ss);
    SOCKET c = accept((SOCKET)listener_fd, (struct sockaddr *)&peer_ss, &peer_len);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(WSAGetLastError());
    }
    wing_prepare_nonblocking_cloexec(c);
#else
    socklen_t peer_len = (socklen_t)sizeof(peer_ss);
#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    SOCKET c = accept4((int)listener_fd, (struct sockaddr *)&peer_ss, &peer_len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(errno);
    }
    c = wing_avoid_fd_zero(c);
    if (c == INVALID_SOCKET) return -2;
#else
    SOCKET c = accept((int)listener_fd, (struct sockaddr *)&peer_ss, &peer_len);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(errno);
    }
    c = wing_avoid_fd_zero(c);
    if (c == INVALID_SOCKET) return -2;
    wing_prepare_nonblocking_cloexec(c);
#endif
#endif

    int nodelay = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

    int32_t plen = wing_format_sockaddr_ip_port(&peer_ss, out_peer_ip, out_peer_port);
    if (plen < 0) {
        wing_close_preserve_errno(c);
        return -2;
    }
    if (out_peer_ip_len) *out_peer_ip_len = plen;

    struct sockaddr_storage dst_ss;
    if (wing_fetch_accepted_dst(c, peer_ss.ss_family, mode_flags, &dst_ss) != 0) {
        wing_close_preserve_errno(c);
        return -2;
    }

    int32_t dlen_str = wing_format_sockaddr_ip_port(&dst_ss, out_dst_ip, out_dst_port);
    if (dlen_str < 0) {
        wing_close_preserve_errno(c);
        return -2;
    }
    if (out_dst_ip_len) *out_dst_ip_len = dlen_str;

    return (int64_t)c;
}

static int64_t wing_tcp_accept_one_bin(int64_t listener_fd, int32_t need_dst, uint8_t peer_ip16[16],
                                       uint8_t *peer_family, uint16_t *peer_port, uint8_t dst_ip16[16],
                                       uint8_t *dst_family, uint16_t *dst_port) {
    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
#ifdef _WIN32
    int peer_len = (int)sizeof(peer_ss);
    SOCKET c = accept((SOCKET)listener_fd, (struct sockaddr *)&peer_ss, &peer_len);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(WSAGetLastError());
    }
    wing_prepare_nonblocking_cloexec(c);
#else
    socklen_t peer_len = (socklen_t)sizeof(peer_ss);
#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    SOCKET c = accept4((int)listener_fd, (struct sockaddr *)&peer_ss, &peer_len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(errno);
    }
    c = wing_avoid_fd_zero(c);
    if (c == INVALID_SOCKET) return -2;
#else
    SOCKET c = accept((int)listener_fd, (struct sockaddr *)&peer_ss, &peer_len);
    if (c == INVALID_SOCKET) {
        return wing_classify_accept_err(errno);
    }
    c = wing_avoid_fd_zero(c);
    if (c == INVALID_SOCKET) return -2;
    wing_prepare_nonblocking_cloexec(c);
#endif
#endif

    uint16_t pport = 0;
    int32_t pfam = wing_sockaddr_to_bin(&peer_ss, peer_ip16, &pport);
    if (pfam < 0) {
        wing_close_preserve_errno(c);
        return -2;
    }
    if (peer_family) *peer_family = (uint8_t)pfam;
    if (peer_port) *peer_port = pport;

    if (need_dst != 0 && dst_ip16 != NULL) {
        struct sockaddr_storage dst_ss;
        if (wing_fetch_accepted_dst(c, peer_ss.ss_family, need_dst, &dst_ss) != 0) {
            wing_close_preserve_errno(c);
            return -2;
        }
        uint16_t dport = 0;
        int32_t dfam = wing_sockaddr_to_bin(&dst_ss, dst_ip16, &dport);
        if (dfam < 0) {
            wing_close_preserve_errno(c);
            return -2;
        }
        if (dst_family) *dst_family = (uint8_t)dfam;
        if (dst_port) *dst_port = dport;
    } else {
        if (dst_ip16) memset(dst_ip16, 0, 16);
        if (dst_family) *dst_family = 0;
        if (dst_port) *dst_port = 0;
    }
    return (int64_t)c;
}

int64_t wing_tcp_accept_bin(int64_t listener_fd, int32_t need_dst, wing_bytes_rw out_peer_ip16,
                            uint8_t *out_peer_family, uint16_t *out_peer_port, wing_bytes_rw out_dst_ip16,
                            uint8_t *out_dst_family, uint16_t *out_dst_port) {
    if (out_peer_family) *out_peer_family = 0;
    if (out_peer_port) *out_peer_port = 0;
    if (out_dst_family) *out_dst_family = 0;
    if (out_dst_port) *out_dst_port = 0;
    if (listener_fd <= 0 || out_peer_ip16.data == NULL || out_peer_ip16.len < 16) return -2;
    if (need_dst != 0 && (out_dst_ip16.data == NULL || out_dst_ip16.len < 16)) return -2;
    return wing_tcp_accept_one_bin(listener_fd, need_dst, out_peer_ip16.data, out_peer_family, out_peer_port,
                                   need_dst != 0 ? out_dst_ip16.data : NULL, out_dst_family, out_dst_port);
}

int32_t wing_tcp_accept_batch_bin(int64_t listener_fd, int32_t need_dst, wing_slice_i64 out_fds,
                                  wing_bytes_rw out_peer_ips, wing_bytes_rw out_peer_fams,
                                  wing_slice_u16 out_peer_ports, wing_bytes_rw out_dst_ips, wing_bytes_rw out_dst_fams,
                                  wing_slice_u16 out_dst_ports, int32_t *out_stop_rc) {
    if (out_stop_rc) *out_stop_rc = 0;
    if (listener_fd <= 0 || !out_fds.data || out_fds.len <= 0 || !out_peer_ips.data || !out_peer_fams.data ||
        !out_peer_ports.data) {
        if (out_stop_rc) *out_stop_rc = -2;
        return 0;
    }
    int64_t max_n = out_fds.len;
    if (out_peer_fams.len < max_n) max_n = out_peer_fams.len;
    if (out_peer_ports.len < max_n) max_n = out_peer_ports.len;
    if (out_peer_ips.len / 16 < max_n) max_n = out_peer_ips.len / 16;
    if (need_dst != 0) {
        if (!out_dst_ips.data || !out_dst_fams.data || !out_dst_ports.data) {
            if (out_stop_rc) *out_stop_rc = -2;
            return 0;
        }
        if (out_dst_fams.len < max_n) max_n = out_dst_fams.len;
        if (out_dst_ports.len < max_n) max_n = out_dst_ports.len;
        if (out_dst_ips.len / 16 < max_n) max_n = out_dst_ips.len / 16;
    }
    if (max_n > 64) max_n = 64;

    int32_t count = 0;
    for (int64_t i = 0; i < max_n; i++) {
        int64_t rc = wing_tcp_accept_one_bin(
            listener_fd, need_dst, out_peer_ips.data + i * 16, &out_peer_fams.data[i], &out_peer_ports.data[i],
            need_dst != 0 ? (out_dst_ips.data + i * 16) : NULL, need_dst != 0 ? &out_dst_fams.data[i] : NULL,
            need_dst != 0 ? &out_dst_ports.data[i] : NULL);
        if (rc <= 0) {
            if (out_stop_rc) *out_stop_rc = (int32_t)rc;
            break;
        }
        out_fds.data[i] = rc;
        count++;
    }
    return count;
}

int32_t wing_tcp_getsockname_bin(int64_t sock_fd, wing_bytes_rw out_ip16, uint8_t *out_family, uint16_t *out_port) {
    if (out_family) *out_family = 0;
    if (out_port) *out_port = 0;
    if (sock_fd <= 0 || out_ip16.data == NULL || out_ip16.len < 16) return -1;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
#ifdef _WIN32
    int len = (int)sizeof(ss);
#else
    socklen_t len = (socklen_t)sizeof(ss);
#endif
    if (getsockname((SOCKET)sock_fd, (struct sockaddr *)&ss, &len) != 0) return -1;
    int32_t fam = wing_sockaddr_to_bin(&ss, out_ip16.data, out_port);
    if (fam < 0) return -1;
    if (out_family) *out_family = (uint8_t)fam;
    return 0;
}

int32_t wing_tcp_getpeername_bin(int64_t sock_fd, wing_bytes_rw out_ip16, uint8_t *out_family, uint16_t *out_port) {
    if (out_family) *out_family = 0;
    if (out_port) *out_port = 0;
    if (sock_fd <= 0 || out_ip16.data == NULL || out_ip16.len < 16) return -1;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
#ifdef _WIN32
    int len = (int)sizeof(ss);
#else
    socklen_t len = (socklen_t)sizeof(ss);
#endif
    if (getpeername((SOCKET)sock_fd, (struct sockaddr *)&ss, &len) != 0) return -1;
    int32_t fam = wing_sockaddr_to_bin(&ss, out_ip16.data, out_port);
    if (fam < 0) return -1;
    if (out_family) *out_family = (uint8_t)fam;
    return 0;
}

int32_t wing_tcp_set_mss(int64_t sock_fd, int32_t mss) {
    if (sock_fd <= 0 || mss < 536 || mss > 65495) return -1;
#if defined(TCP_MAXSEG) && !defined(_WIN32)
    int val = (int)mss;
    return setsockopt((SOCKET)sock_fd, IPPROTO_TCP, TCP_MAXSEG, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)sock_fd;
    (void)mss;
    return 0;
#endif
}

int32_t wing_tcp_set_rcvbuf(int64_t sock_fd, int32_t bytes) {
    if (sock_fd <= 0 || bytes <= 0) return -1;
    int val = (int)bytes;
    return setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_RCVBUF, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
}

int32_t wing_tcp_set_sndbuf(int64_t sock_fd, int32_t bytes) {
    if (sock_fd <= 0 || bytes <= 0) return -1;
    int val = (int)bytes;
    return setsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_SNDBUF, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
}

int32_t wing_tcp_set_ipv6_only(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#if defined(IPV6_V6ONLY)
    int val = enable ? 1 : 0;
    return setsockopt((SOCKET)sock_fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&val, sizeof(val)) == 0 ? 0 : -1;
#else
    (void)enable;
    return 0;
#endif
}

// Configures Windows FILE_SKIP_COMPLETION_PORT_ON_SUCCESS notification mode on overlapped sockets.
int32_t wing_tcp_set_skip_iocp_on_success(int64_t sock_fd, int32_t enable) {
    if (sock_fd <= 0) return -1;
#ifdef _WIN32
    if (!enable) return 0;
    if (!SetFileCompletionNotificationModes((HANDLE)(SOCKET)sock_fd, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)) {
        return -1;
    }
    return 0;
#else
    (void)enable;
    return 0;
#endif
}

static int64_t wing_tcp_connect_sockaddr_opts(const struct sockaddr_storage *src_ss, int src_len,
                                              const struct sockaddr_storage *dst_ss, int family, int dst_len,
                                              uint32_t so_mark, int32_t ttl, int32_t mss, int32_t rcvbuf,
                                              int32_t window_clamp, uint32_t notsent_lowat, uint16_t local_port_lo,
                                              uint16_t local_port_hi, int32_t tcp_nodelay, int32_t ka_idle,
                                              int32_t ka_intvl, int32_t ka_cnt, uint32_t user_timeout_ms,
                                              int32_t *out_state, int32_t *out_err) {
#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    SOCKET s = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = wing_map_connect_errno(errno);
        return -1;
    }
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = wing_map_connect_errno(errno);
        return -1;
    }
#else
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = wing_map_connect_errno(wing_last_sock_err());
        return -1;
    }
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = wing_map_connect_errno(errno);
        return -1;
    }
#endif
    wing_prepare_nonblocking_cloexec(s);
#endif

    int opt = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
#endif
    int nd = tcp_nodelay ? 1 : 0;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof(nd));

#ifdef __linux__
    if (so_mark != 0) {
        uint32_t mk = so_mark;
        if (setsockopt(s, SOL_SOCKET, SO_MARK, &mk, sizeof(mk)) != 0) {
            if (out_err) *out_err = wing_map_connect_errno(errno);
            wing_close_preserve_errno(s);
            return -1;
        }
    }
    if (src_ss != NULL && src_len > 0) {
        int fb = 1;
        if (family == AF_INET6) {
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_FREEBIND, &fb, sizeof(fb));
        } else {
            (void)setsockopt(s, IPPROTO_IP, IP_FREEBIND, &fb, sizeof(fb));
        }
        (void)setsockopt(s, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &fb, sizeof(fb));
    }
    if (window_clamp > 0) {
        int wc = (int)window_clamp;
        (void)setsockopt(s, IPPROTO_TCP, TCP_WINDOW_CLAMP, &wc, sizeof(wc));
    }
    if (local_port_lo > 0 && local_port_hi >= local_port_lo) {
        uint32_t range = ((uint32_t)local_port_hi << 16) | (uint32_t)local_port_lo;
        (void)setsockopt(s, IPPROTO_IP, IP_LOCAL_PORT_RANGE, &range, sizeof(range));
    }
#else
    (void)so_mark;
    (void)window_clamp;
    (void)local_port_lo;
    (void)local_port_hi;
#endif
#if defined(TCP_NOTSENT_LOWAT) && !defined(_WIN32)
    if (notsent_lowat > 0) {
        unsigned int nl = (unsigned int)notsent_lowat;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &nl, sizeof(nl));
    }
#else
    (void)notsent_lowat;
#endif

    // Apply pre-connect SYN profile options (TTL/hop-limit, MSS, RCVBUF) BEFORE connect().
    if (ttl > 0 && ttl <= 255) {
        int t = (int)ttl;
        if (family == AF_INET6) {
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&t, sizeof(t));
        } else {
            (void)setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&t, sizeof(t));
        }
    }
    if (mss >= 536 && mss <= 65495) {
        (void)wing_tcp_set_mss((int64_t)s, mss);
    }
    if (rcvbuf > 0) {
        (void)wing_tcp_set_rcvbuf((int64_t)s, rcvbuf);
    }

    if (src_ss != NULL && src_len > 0) {
#ifdef _WIN32
        if (bind(s, (const struct sockaddr *)src_ss, src_len) != 0) {
#else
        if (bind(s, (const struct sockaddr *)src_ss, (socklen_t)src_len) != 0) {
#endif
            if (out_err) *out_err = wing_map_connect_errno(wing_last_sock_err());
            wing_close_preserve_errno(s);
            return -1;
        }
    }

    if (ka_idle > 0) {
        int ki = ka_intvl > 0 ? ka_intvl : 5;
        int kc = ka_cnt > 0 ? ka_cnt : 3;
        (void)wing_tcp_set_keepalive_params((int64_t)s, ka_idle, ki, kc);
    }
    if (user_timeout_ms > 0) {
        (void)wing_tcp_set_user_timeout((int64_t)s, user_timeout_ms);
    }

#ifdef _WIN32
    int rc = connect(s, (const struct sockaddr *)dst_ss, dst_len);
#else
    int rc = connect(s, (const struct sockaddr *)dst_ss, (socklen_t)dst_len);
#endif
    if (rc == 0) {
        if (out_state) *out_state = 0;
        if (out_err) *out_err = 0;
        return (int64_t)s;
    }

    int err = wing_last_sock_err();
#ifdef _WIN32
    if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
#else
    if (err == EINPROGRESS || err == EAGAIN || err == EWOULDBLOCK) {
#endif
        if (out_state) *out_state = 1;
        if (out_err) *out_err = 0;
        return (int64_t)s;
    }

    if (out_err) *out_err = wing_map_connect_errno(err);
    wing_close_preserve_errno(s);
    return -1;
}

int64_t wing_tcp_connect_opts_begin_ex(wing_bytes_ro src_ip, wing_bytes_ro dst_ip, uint16_t dst_port, uint32_t so_mark,
                                       int32_t ttl, int32_t mss, int32_t rcvbuf, int32_t window_clamp,
                                       uint32_t notsent_lowat, uint16_t local_port_lo, uint16_t local_port_hi,
                                       int32_t tcp_nodelay, int32_t ka_idle, int32_t ka_intvl, int32_t ka_cnt,
                                       uint32_t user_timeout_ms, int32_t *out_state, int32_t *out_err) {
    if (out_state) *out_state = -1;
    if (out_err) *out_err = -1;
    if (dst_ip.data == NULL || dst_ip.len <= 0 || dst_ip.len >= 128 || dst_port == 0) return -1;
    if (wing_tcp_init() != 0) return -1;

    char dst_str[128];
    if (slice_to_cstr(dst_ip, dst_str, sizeof(dst_str)) != 0) return -1;

    struct sockaddr_storage dst_ss;
    int family = AF_INET;
    int dst_len = 0;
    if (wing_parse_ip_sockaddr(dst_str, dst_port, 0, &dst_ss, &family, &dst_len) != 0) {
        if (out_err) *out_err = 2;
        return -1;
    }

    struct sockaddr_storage src_ss;
    int src_len = 0;
    const struct sockaddr_storage *src_ptr = NULL;
    if (src_ip.data != NULL && src_ip.len > 0) {
        char src_str[128];
        if (slice_to_cstr(src_ip, src_str, sizeof(src_str)) != 0) return -1;
        int src_family = 0;
        if (wing_parse_ip_sockaddr(src_str, 0, family, &src_ss, &src_family, &src_len) != 0) {
            if (out_err) *out_err = 2;
            return -1;
        }
        src_ptr = &src_ss;
    }

    return wing_tcp_connect_sockaddr_opts(src_ptr, src_len, &dst_ss, family, dst_len, so_mark, ttl, mss, rcvbuf,
                                          window_clamp, notsent_lowat, local_port_lo, local_port_hi, tcp_nodelay,
                                          ka_idle, ka_intvl, ka_cnt, user_timeout_ms, out_state, out_err);
}

int64_t wing_tcp_connect_opts_begin(wing_bytes_ro src_ip, wing_bytes_ro dst_ip, uint16_t dst_port, uint32_t so_mark,
                                    int32_t ttl, int32_t mss, int32_t rcvbuf, int32_t tcp_nodelay, int32_t ka_idle,
                                    int32_t ka_intvl, int32_t ka_cnt, uint32_t user_timeout_ms, int32_t *out_state,
                                    int32_t *out_err) {
    return wing_tcp_connect_opts_begin_ex(src_ip, dst_ip, dst_port, so_mark, ttl, mss, rcvbuf, 0, 0, 0, 0, tcp_nodelay,
                                          ka_idle, ka_intvl, ka_cnt, user_timeout_ms, out_state, out_err);
}

int64_t wing_tcp_connect_bin(wing_bytes_ro src_ip16, uint8_t src_family, wing_bytes_ro dst_ip16, uint8_t dst_family,
                             uint16_t dst_port, uint32_t so_mark, int32_t ttl, int32_t mss, int32_t rcvbuf,
                             int32_t window_clamp, uint32_t notsent_lowat, uint16_t local_port_lo,
                             uint16_t local_port_hi, int32_t tcp_nodelay, int32_t ka_idle, int32_t ka_intvl,
                             int32_t ka_cnt, uint32_t user_timeout_ms, int32_t *out_state, int32_t *out_err) {
    if (out_state) *out_state = -1;
    if (out_err) *out_err = -1;
    if (dst_ip16.data == NULL || dst_ip16.len < 16 || dst_port == 0 || (dst_family != 4 && dst_family != 6)) {
        if (out_err) *out_err = 2;
        return -1;
    }
    if (wing_tcp_init() != 0) return -1;

    struct sockaddr_storage dst_ss;
    int family = AF_INET;
    int dst_len = 0;
    if (wing_bin_to_sockaddr(dst_ip16.data, dst_family, dst_port, dst_family == 6 ? 1 : 0, &dst_ss, &family,
                             &dst_len) != 0) {
        if (out_err) *out_err = 2;
        return -1;
    }

    struct sockaddr_storage src_ss;
    int src_len = 0;
    const struct sockaddr_storage *src_ptr = NULL;
    if (src_family != 0) {
        if (src_family != dst_family || src_ip16.data == NULL || src_ip16.len < 16) {
            if (out_err) *out_err = 2;
            return -1;
        }
        int src_fam_out = 0;
        if (wing_bin_to_sockaddr(src_ip16.data, src_family, 0, dst_family == 6 ? 1 : 0, &src_ss, &src_fam_out,
                                 &src_len) != 0) {
            if (out_err) *out_err = 2;
            return -1;
        }
        src_ptr = &src_ss;
    }

    return wing_tcp_connect_sockaddr_opts(src_ptr, src_len, &dst_ss, family, dst_len, so_mark, ttl, mss, rcvbuf,
                                          window_clamp, notsent_lowat, local_port_lo, local_port_hi, tcp_nodelay,
                                          ka_idle, ka_intvl, ka_cnt, user_timeout_ms, out_state, out_err);
}

int32_t wing_tcp_connect_status(int64_t sock_fd) {
    if (sock_fd <= 0) return -1;
    int sock_err = 0;
#ifdef _WIN32
    int err_len = (int)sizeof(sock_err);
#else
    socklen_t err_len = (socklen_t)sizeof(sock_err);
#endif
    if (getsockopt((SOCKET)sock_fd, SOL_SOCKET, SO_ERROR, (char *)&sock_err, &err_len) != 0) return -1;
    return wing_map_connect_errno(sock_err);
}

int32_t wing_tcp_recv_peek(int64_t sock_fd, wing_bytes_rw dst) {
#ifdef _WIN32
    if (sock_fd <= 0 || dst.data == NULL || dst.len <= 0) return -1;
    WSAPOLLFD pfd;
    pfd.fd = (SOCKET)sock_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = WSAPoll(&pfd, 1, 0);
    if (pr == 0) return -2;
    if (pr < 0) return -1;
    if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & (POLLIN | POLLHUP)) == 0) {
        return -1;
    }
    int r = recv((SOCKET)sock_fd, (char *)dst.data, wing_clamp_win_len(dst.len), MSG_PEEK);
    if (r >= 0) return (int32_t)r;
    return (WSAGetLastError() == WSAEWOULDBLOCK) ? -2 : -1;
#else
    if (sock_fd < 0 || dst.data == NULL || dst.len <= 0) return -1;
    ssize_t r = 0;
    do {
        r = recv((int)sock_fd, dst.data, (size_t)dst.len, MSG_PEEK | MSG_DONTWAIT);
    } while (r < 0 && errno == EINTR);
    if (r >= 0) return (int32_t)r;
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
#endif
}

int32_t wing_tcp_set_ttl(int64_t sock_fd, int32_t ttl, int32_t is_ipv6) {
    if (sock_fd <= 0 || ttl <= 0 || ttl > 255) return -1;
    SOCKET s = (SOCKET)sock_fd;
    if (is_ipv6) {
        return setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&ttl, sizeof(ttl)) == 0 ? 0 : -1;
    }
    return setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&ttl, sizeof(ttl)) == 0 ? 0 : -1;
}

int32_t wing_pipe_create_sized(int64_t *out_read_fd, int64_t *out_write_fd, int32_t size_bytes) {
    if (out_read_fd) *out_read_fd = -1;
    if (out_write_fd) *out_write_fd = -1;
#ifdef __linux__
    int fds[2] = {-1, -1};
    if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return -1;
    fds[0] = wing_avoid_fd_zero(fds[0]);
    if (fds[0] < 0) {
        close(fds[1]);
        return -1;
    }
    if (size_bytes > 0) {
        int req = (int)size_bytes;
        if (fcntl(fds[1], F_SETPIPE_SZ, req) < 0) {
            int pfd = open("/proc/sys/fs/pipe-max-size", O_RDONLY | O_CLOEXEC);
            if (pfd >= 0) {
                char buf[32];
                ssize_t n = read(pfd, buf, sizeof(buf) - 1);
                close(pfd);
                if (n > 0) {
                    buf[n] = '\0';
                    long pmax = strtol(buf, NULL, 10);
                    if (pmax > 0 && pmax < (long)req) {
                        req = (int)pmax;
                        (void)fcntl(fds[1], F_SETPIPE_SZ, req);
                    }
                }
            }
            while (req > 65536 && fcntl(fds[1], F_SETPIPE_SZ, req) < 0) {
                req /= 2;
            }
        }
    }
    if (out_read_fd) *out_read_fd = (int64_t)fds[0];
    if (out_write_fd) *out_write_fd = (int64_t)fds[1];
    return 0;
#else
    (void)size_bytes;
    return -1;
#endif
}

int32_t wing_pipe_create(int64_t *out_read_fd, int64_t *out_write_fd) {
    return wing_pipe_create_sized(out_read_fd, out_write_fd, 65536);
}

void wing_pipe_close(int64_t read_fd, int64_t write_fd) {
#if !defined(_WIN32)
    if (read_fd >= 0 && read_fd <= (int64_t)INT_MAX) close((int)read_fd);
    if (write_fd >= 0 && write_fd <= (int64_t)INT_MAX) close((int)write_fd);
#else
    (void)read_fd;
    (void)write_fd;
#endif
}

// Splices up to `max_bytes` from `src_fd` to `dst_fd` via a shared worker pipe.
// Always drains the pipe completely before returning (FIONREAD == 0 invariant).
// Returns: 0=Ok, 1=Eof, 2=WouldBlock, 3=Spilled (tail saved in spill_dst), <0=Err.
int32_t wing_tcp_splice_burst(int64_t src_fd, int64_t dst_fd, int64_t pipe_r, int64_t pipe_w, int64_t max_bytes,
                              wing_bytes_rw spill_dst, int64_t *out_moved, int64_t *out_spilled) {
    if (out_moved) *out_moved = 0;
    if (out_spilled) *out_spilled = 0;
#ifdef __linux__
    if (src_fd <= 0 || src_fd > (int64_t)INT_MAX || dst_fd <= 0 || dst_fd > (int64_t)INT_MAX || pipe_r < 0 ||
        pipe_r > (int64_t)INT_MAX || pipe_w < 0 || pipe_w > (int64_t)INT_MAX || max_bytes <= 0) {
        return -1;
    }
    int64_t chunk = max_bytes > 1048576 ? 1048576 : max_bytes;
    if (spill_dst.data != NULL && spill_dst.len > 0 && chunk > spill_dst.len) {
        chunk = spill_dst.len;
    }

    ssize_t pulled = 0;
    do {
        pulled = splice((int)src_fd, NULL, (int)pipe_w, NULL, (size_t)chunk, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    } while (pulled < 0 && errno == EINTR);
    if (pulled == 0) return 1;
    if (pulled < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 2 : -1;
    }

    int64_t in_pipe = (int64_t)pulled;
    int64_t moved = 0;
    int dst_eagain = 0;
    int dst_err = 0;
    while (in_pipe > 0) {
        ssize_t pushed = 0;
        do {
            pushed = splice((int)pipe_r, NULL, (int)dst_fd, NULL, (size_t)in_pipe, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (pushed < 0 && errno == EINTR);
        if (pushed > 0) {
            in_pipe -= (int64_t)pushed;
            moved += (int64_t)pushed;
            continue;
        }
        if (pushed < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            dst_eagain = 1;
            break;
        }
        dst_err = 1;
        break;
    }
    if (out_moved) *out_moved = moved;
    if (in_pipe == 0) return 0;

    if (dst_eagain && spill_dst.data != NULL && spill_dst.len >= in_pipe) {
        int64_t spilled = 0;
        while (spilled < in_pipe) {
            ssize_t r = 0;
            do {
                r = read((int)pipe_r, spill_dst.data + spilled, (size_t)(in_pipe - spilled));
            } while (r < 0 && errno == EINTR);
            if (r <= 0) {
                dst_err = 1;
                break;
            }
            spilled += (int64_t)r;
        }
        if (!dst_err && spilled == in_pipe) {
            if (out_spilled) *out_spilled = spilled;
            return 3;
        }
        in_pipe -= spilled;
    }

    uint8_t trash[4096];
    while (in_pipe > 0) {
        size_t req = in_pipe < (int64_t)sizeof(trash) ? (size_t)in_pipe : sizeof(trash);
        ssize_t r = 0;
        do {
            r = read((int)pipe_r, trash, req);
        } while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        in_pipe -= (int64_t)r;
    }
    return -1;
#else
    (void)src_fd;
    (void)dst_fd;
    (void)pipe_r;
    (void)pipe_w;
    (void)max_bytes;
    (void)spill_dst;
    return -1;
#endif
}

int64_t wing_tcp_splice_chunk(int64_t src_fd, int64_t dst_fd, int64_t pipe_r, int64_t pipe_w, int64_t max_bytes,
                              int64_t *in_pipe_bytes) {
#ifdef __linux__
    if (src_fd < 0 || src_fd > (int64_t)INT_MAX || dst_fd < 0 || dst_fd > (int64_t)INT_MAX || pipe_r < 0 ||
        pipe_r > (int64_t)INT_MAX || pipe_w < 0 || pipe_w > (int64_t)INT_MAX || max_bytes <= 0 ||
        in_pipe_bytes == NULL || *in_pipe_bytes < 0) {
        return -1;
    }
    if (*in_pipe_bytes == 0) {
        int64_t chunk = max_bytes < 65536 ? max_bytes : 65536;
        ssize_t pulled = 0;
        do {
            pulled = splice((int)src_fd, NULL, (int)pipe_w, NULL, (size_t)chunk, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (pulled < 0 && errno == EINTR);
        if (pulled == 0) return 0;
        if (pulled < 0) {
            return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
        }
        *in_pipe_bytes = (int64_t)pulled;
    }
    int64_t total_out = 0;
    while (*in_pipe_bytes > 0) {
        ssize_t pushed = 0;
        do {
            pushed = splice((int)pipe_r, NULL, (int)dst_fd, NULL, (size_t)(*in_pipe_bytes),
                            SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (pushed < 0 && errno == EINTR);
        if (pushed > 0) {
            *in_pipe_bytes -= (int64_t)pushed;
            total_out += (int64_t)pushed;
            continue;
        }
        if (pushed < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return total_out > 0 ? total_out : -2;
        }
        return total_out > 0 ? total_out : -1;
    }
    return total_out;
#else
    (void)src_fd;
    (void)dst_fd;
    (void)pipe_r;
    (void)pipe_w;
    (void)max_bytes;
    (void)in_pipe_bytes;
    return -1;
#endif
}

static void wing_append_ip_line(wing_bytes_rw out_buf, int64_t *pos, const char *ip_str) {
    if (ip_str == NULL || ip_str[0] == '\0') return;
    size_t slen = strlen(ip_str);
    if (*pos + (int64_t)slen + 1 > out_buf.len) return;
    memcpy(out_buf.data + *pos, ip_str, slen);
    *pos += (int64_t)slen;
    out_buf.data[*pos] = '\n';
    *pos += 1;
}

int32_t wing_net_get_local_ips(wing_bytes_rw out_buf) {
    if (out_buf.data == NULL || out_buf.len <= 0) return -1;
    if (wing_tcp_init() != 0) return -1;
    int64_t pos = 0;

#ifdef _WIN32
    wing_append_ip_line(out_buf, &pos, "127.0.0.1");
    wing_append_ip_line(out_buf, &pos, "::1");
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(hostname, NULL, &hints, &res) == 0 && res != NULL) {
            for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
                char ipbuf[INET6_ADDRSTRLEN];
                ipbuf[0] = '\0';
                if (p->ai_family == AF_INET) {
                    const struct sockaddr_in *s4 = (const struct sockaddr_in *)p->ai_addr;
                    if (inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                        wing_append_ip_line(out_buf, &pos, ipbuf);
                    }
                } else if (p->ai_family == AF_INET6) {
                    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)p->ai_addr;
                    if (s6->sin6_scope_id == 0 && inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                        wing_append_ip_line(out_buf, &pos, ipbuf);
                    }
                }
            }
            freeaddrinfo(res);
        }
    }
#else
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) == 0 && ifap != NULL) {
        for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr == NULL) continue;
            char ipbuf[INET6_ADDRSTRLEN];
            ipbuf[0] = '\0';
            if (ifa->ifa_addr->sa_family == AF_INET) {
                const struct sockaddr_in *s4 = (const struct sockaddr_in *)ifa->ifa_addr;
                if (inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                    wing_append_ip_line(out_buf, &pos, ipbuf);
                }
            } else if (ifa->ifa_addr->sa_family == AF_INET6) {
                const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
                if (s6->sin6_scope_id == 0 && inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf)) != NULL) {
                    wing_append_ip_line(out_buf, &pos, ipbuf);
                }
            }
        }
        freeifaddrs(ifap);
    } else {
        wing_append_ip_line(out_buf, &pos, "127.0.0.1");
        wing_append_ip_line(out_buf, &pos, "::1");
    }
#endif
    return (int32_t)pos;
}

int64_t wing_udp_open_dual(wing_bytes_ro bind_ip, uint16_t bind_port, int32_t flags) {
    if (wing_tcp_init() != 0) return -1;

    char bind_str[128];
    if (slice_to_cstr(bind_ip, bind_str, sizeof(bind_str)) != 0) return -1;

    int force_family = ((flags & 2) != 0 || (flags & 32) != 0) ? AF_INET6 : AF_INET;
    if (bind_str[0] != '\0') {
        force_family = (strchr(bind_str, ':') != NULL) ? AF_INET6 : AF_INET;
    }

    struct sockaddr_storage ss;
    int family = AF_INET;
    int ss_len = 0;
    if (wing_parse_ip_sockaddr(bind_str, bind_port, force_family, &ss, &family, &ss_len) != 0) return -1;

#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    SOCKET s = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -1;
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#else
    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -1;
#if !defined(_WIN32)
    s = wing_avoid_fd_zero(s);
    if (s == INVALID_SOCKET) return -1;
#endif
    wing_prepare_nonblocking_cloexec(s);
#endif
    int opt = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
#if defined(SO_REUSEPORT)
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&opt, sizeof(opt));
#endif
#endif
    if (family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&ss;
        int is_wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) != 0;
        int v6only = ((flags & 32) != 0 || !is_wildcard_v6) ? 1 : 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof(v6only)) == SOCKET_ERROR) {
            wing_close_preserve_errno(s);
            return -1;
        }
    }
#ifdef __linux__
    if ((flags & 4) != 0) {
        int fb = 1;
        if (family == AF_INET6) {
            setsockopt(s, IPPROTO_IPV6, IPV6_FREEBIND, &fb, sizeof(fb));
        } else {
            setsockopt(s, IPPROTO_IP, IP_FREEBIND, &fb, sizeof(fb));
        }
    }
#endif

    if (bind_str[0] != '\0' || bind_port != 0) {
#ifdef _WIN32
        if (bind(s, (struct sockaddr *)&ss, ss_len) != 0) {
#else
        if (bind(s, (struct sockaddr *)&ss, (socklen_t)ss_len) != 0) {
#endif
            closesocket(s);
            return -1;
        }
    }
    if ((flags & 8) != 0) (void)wing_udp_set_ecn((int64_t)s, 1);
    if ((flags & 16) != 0) (void)wing_udp_set_pktinfo((int64_t)s, 1);
    return (int64_t)s;
}

static int wing_sock_is_af_inet6(SOCKET s) {
    struct sockaddr_storage local_ss;
    memset(&local_ss, 0, sizeof(local_ss));
#ifdef _WIN32
    int local_len = (int)sizeof(local_ss);
#else
    socklen_t local_len = (socklen_t)sizeof(local_ss);
#endif
    if (getsockname(s, (struct sockaddr *)&local_ss, &local_len) == 0) {
        return local_ss.ss_family == AF_INET6;
    }
#ifdef _WIN32
    WSAPROTOCOL_INFOW pi;
    int pi_len = (int)sizeof(pi);
    if (getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &pi_len) == 0) {
        return pi.iAddressFamily == AF_INET6;
    }
#elif defined(SO_DOMAIN)
    int domain = 0;
    socklen_t dlen = (socklen_t)sizeof(domain);
    if (getsockopt(s, SOL_SOCKET, SO_DOMAIN, &domain, &dlen) == 0) {
        return domain == AF_INET6;
    }
#else
    int v6only = 0;
    socklen_t opt_len = (socklen_t)sizeof(v6only);
    if (getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &opt_len) == 0) {
        return 1;
    }
#endif
    return 0;
}

int32_t wing_udp_sendto_dual(int64_t sock_fd, wing_bytes_ro data, wing_bytes_ro dst_ip, uint16_t dst_port) {
    if (sock_fd <= 0 || data.data == NULL || data.len < 0 || dst_ip.data == NULL || dst_ip.len <= 0 ||
        dst_ip.len >= 128 || dst_port == 0) {
        return -1;
    }
    char dst_str[128];
    if (slice_to_cstr(dst_ip, dst_str, sizeof(dst_str)) != 0) return -1;

    struct sockaddr_storage ss;
    int family = AF_INET;
    int ss_len = 0;
    if (wing_parse_ip_sockaddr(dst_str, dst_port, 0, &ss, &family, &ss_len) != 0) return -1;

    if (family == AF_INET && wing_sock_is_af_inet6((SOCKET)sock_fd)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&ss;
        struct sockaddr_in6 mapped;
        memset(&mapped, 0, sizeof(mapped));
        mapped.sin6_family = AF_INET6;
        mapped.sin6_port = s4->sin_port;
        mapped.sin6_addr.s6_addr[10] = 0xFF;
        mapped.sin6_addr.s6_addr[11] = 0xFF;
        memcpy(&mapped.sin6_addr.s6_addr[12], &s4->sin_addr, 4);
        memcpy(&ss, &mapped, sizeof(mapped));
        family = AF_INET6;
        ss_len = (int)sizeof(mapped);
    }

#ifdef _WIN32
    int sent = sendto((SOCKET)sock_fd, (const char *)data.data, wing_clamp_win_len(data.len), 0, (struct sockaddr *)&ss,
                      ss_len);
    if (sent >= 0) return (int32_t)sent;
    if (WSAGetLastError() == WSAEWOULDBLOCK) return -2;
    return -1;
#else
    ssize_t sent = 0;
    do {
        sent =
            sendto((int)sock_fd, data.data, (size_t)data.len, MSG_NOSIGNAL, (struct sockaddr *)&ss, (socklen_t)ss_len);
    } while (sent < 0 && errno == EINTR);
    if (sent >= 0) return sent > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)sent;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
    return -1;
#endif
}

int32_t wing_udp_recvfrom_dual(int64_t sock_fd, wing_bytes_rw out_buf, wing_bytes_rw out_peer_ip,
                               int32_t *out_peer_ip_len, uint16_t *out_peer_port) {
    if (out_peer_ip_len) *out_peer_ip_len = 0;
    if (out_peer_port) *out_peer_port = 0;
    if (sock_fd <= 0 || out_buf.data == NULL || out_buf.len <= 0) return -1;

    struct sockaddr_storage peer_ss;
    memset(&peer_ss, 0, sizeof(peer_ss));
#ifdef _WIN32
    int addr_len = (int)sizeof(peer_ss);
    int got = recvfrom((SOCKET)sock_fd, (char *)out_buf.data, wing_clamp_win_len(out_buf.len), 0,
                       (struct sockaddr *)&peer_ss, &addr_len);
    if (got < 0) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return -2;
        return -1;
    }
#else
    socklen_t addr_len = (socklen_t)sizeof(peer_ss);
    ssize_t got = 0;
    size_t req_len = out_buf.len > (int64_t)INT32_MAX ? (size_t)INT32_MAX : (size_t)out_buf.len;
    do {
        got = recvfrom((int)sock_fd, (char *)out_buf.data, req_len, 0, (struct sockaddr *)&peer_ss, &addr_len);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
#endif
    if (out_peer_ip.data != NULL && out_peer_ip.len > 0) {
        int32_t plen = wing_format_sockaddr_ip_port(&peer_ss, out_peer_ip, out_peer_port);
        if (out_peer_ip_len && plen > 0) *out_peer_ip_len = plen;
    }
    return (int32_t)got;
}

// ---- AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS + SO_PEERCRED (Linux) --------------

int64_t wing_unix_seq_listen(wing_bytes_ro path, int32_t backlog) {
#if defined(__linux__)
    wing_tcp_init();
    struct sockaddr_un addr;
    char path_str[128];
    if (path.data == NULL || path.len <= 0 || (size_t)path.len >= sizeof(addr.sun_path) ||
        slice_to_cstr(path, path_str, sizeof(path_str)) != 0 || path_str[0] == '\0') {
        return -1;
    }
    // Defense(toctou-unix-bind): Bind directly without lstat()+unlink() (CWE-367).
    // Kernel bind() is atomic and fails with EADDRINUSE if any entry already exists,
    // avoiding symlink/regular-file replacement races between check and unlink.
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    s = wing_avoid_fd_zero(s);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_str, (size_t)path.len);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, backlog > 0 ? backlog : 16) != 0) {
        wing_close_preserve_errno(s);
        return -1;
    }
    return (int64_t)s;
#else
    (void)path;
    (void)backlog;
    return -38;
#endif
}

int64_t wing_unix_seq_accept_nb(int64_t lfd, uint32_t *out_peer_uid) {
    if (out_peer_uid) *out_peer_uid = UINT32_MAX;
#if defined(__linux__)
    if (lfd <= 0 || lfd > (int64_t)INT_MAX) return -2;
    int c = accept4((int)lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) return wing_classify_accept_err(errno);
    c = wing_avoid_fd_zero(c);
    if (c < 0) return -2;
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        wing_close_preserve_errno(c);
        return -2;
    }
    if (out_peer_uid) *out_peer_uid = (uint32_t)cred.uid;
    return (int64_t)c;
#else
    (void)lfd;
    return -38;
#endif
}

int64_t wing_unix_seq_connect(wing_bytes_ro path) {
#if defined(__linux__)
    wing_tcp_init();
    struct sockaddr_un addr;
    char path_str[128];
    if (path.data == NULL || path.len <= 0 || (size_t)path.len >= sizeof(addr.sun_path) ||
        slice_to_cstr(path, path_str, sizeof(path_str)) != 0 || path_str[0] == '\0') {
        return -1;
    }
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    s = wing_avoid_fd_zero(s);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_str, (size_t)path.len);
    int rc = 0;
    do {
        rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
    } while (rc < 0 && errno == EINTR);
    if (rc != 0) {
        wing_close_preserve_errno(s);
        return -1;
    }
    return (int64_t)s;
#else
    (void)path;
    return -38;
#endif
}

int32_t wing_scm_send_fds(int64_t ufd, wing_bytes_ro meta, wing_slice_i32_ro fds) {
#if defined(__linux__)
    if (ufd <= 0 || ufd > (int64_t)INT_MAX) return -1;
    if (meta.len < 0 || (meta.len > 0 && meta.data == NULL)) return -1;
    if (fds.len < 0 || fds.len > 253 || (fds.len > 0 && fds.data == NULL)) return -1;

    uint8_t dummy = 0;
    struct iovec iov;
    iov.iov_base = (meta.len > 0) ? (void *)meta.data : (void *)&dummy;
    iov.iov_len = (size_t)meta.len;

    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(253U * sizeof(int))];
    } cbuf;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (fds.len > 0) {
        for (int64_t i = 0; i < fds.len; i++) {
            if (fds.data[i] < 0) return -1;
        }
        size_t fd_bytes = (size_t)fds.len * sizeof(int);
        memset(&cbuf, 0, CMSG_SPACE(fd_bytes));
        msg.msg_control = cbuf.buf;
        msg.msg_controllen = CMSG_SPACE(fd_bytes);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(fd_bytes);
        int *dst_fds = (int *)CMSG_DATA(cm);
        for (int64_t i = 0; i < fds.len; i++) {
            dst_fds[i] = (int)fds.data[i];
        }
    }

    ssize_t sent = 0;
    do {
        sent = sendmsg((int)ufd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }
    return sent > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)sent;
#else
    (void)ufd;
    (void)meta;
    (void)fds;
    return -38;
#endif
}

int32_t wing_scm_recv_fds(int64_t ufd, wing_bytes_rw out_meta, wing_slice_i32 out_fds, int32_t *out_fd_count) {
    if (out_fd_count) *out_fd_count = 0;
#if defined(__linux__)
    if (ufd <= 0 || ufd > (int64_t)INT_MAX) return -1;
    if (out_meta.len < 0 || (out_meta.len > 0 && out_meta.data == NULL)) return -1;
    if (out_fds.len < 0 || (out_fds.len > 0 && out_fds.data == NULL)) return -1;

    uint8_t dummy = 0;
    struct iovec iov;
    iov.iov_base = (out_meta.len > 0) ? (void *)out_meta.data : (void *)&dummy;
    iov.iov_len = (size_t)out_meta.len;

    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(253U * sizeof(int))];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);

    ssize_t got = 0;
    do {
        got = recvmsg((int)ufd, &msg, MSG_CMSG_CLOEXEC);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    }

    int received_fds[253];
    int total_fds = 0;
    int overflow = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t data_bytes = (cm->cmsg_len > CMSG_LEN(0)) ? (size_t)(cm->cmsg_len - CMSG_LEN(0)) : 0U;
            size_t n_fds = data_bytes / sizeof(int);
            const int *src_fds = (const int *)CMSG_DATA(cm);
            for (size_t i = 0; i < n_fds; i++) {
                int fd = src_fds[i];
                if (total_fds < 253) {
                    received_fds[total_fds++] = fd;
                } else {
                    if (fd >= 0) close(fd);
                    overflow = 1;
                }
            }
        }
    }

    int ctrunc = (msg.msg_flags & MSG_CTRUNC) != 0;
    int mtrunc = (msg.msg_flags & MSG_TRUNC) != 0;
    if (ctrunc || mtrunc || overflow || (int64_t)total_fds > out_fds.len) {
        for (int i = 0; i < total_fds; i++) {
            if (received_fds[i] >= 0) close(received_fds[i]);
        }
        return -1;
    }
    if (got == 0 && total_fds == 0) {
        return 0;
    }

    for (int i = 0; i < total_fds; i++) {
        out_fds.data[i] = (int32_t)received_fds[i];
    }
    if (out_fd_count) *out_fd_count = (int32_t)total_fds;
    return got > (ssize_t)INT32_MAX ? INT32_MAX : (int32_t)got;
#else
    (void)ufd;
    (void)out_meta;
    (void)out_fds;
    return -38;
#endif
}

int32_t wing_fs_disk_usage_percent(wing_bytes_ro path) {
    if (path.data == NULL || path.len <= 0 || path.len >= 1024) return -1;
    char pstr[1024];
    if (slice_to_cstr(path, pstr, sizeof(pstr)) != 0) return -1;
#ifdef _WIN32
    ULARGE_INTEGER avail_bytes, total_bytes, free_bytes;
    if (!GetDiskFreeSpaceExA(pstr, &avail_bytes, &total_bytes, &free_bytes)) return -1;
    if (total_bytes.QuadPart == 0) return 100;
    uint64_t used = total_bytes.QuadPart - avail_bytes.QuadPart;
    uint64_t pct = (used * 100ULL) / total_bytes.QuadPart;
    return (int32_t)(pct > 100ULL ? 100ULL : pct);
#else
    struct statvfs sv;
    if (statvfs(pstr, &sv) != 0) return -1;
    uint64_t used_blocks = (uint64_t)(sv.f_blocks - sv.f_bfree);
    uint64_t total_user = used_blocks + (uint64_t)sv.f_bavail;
    if (total_user == 0) return 100;
    uint64_t pct = (used_blocks * 100ULL) / total_user;
    return (int32_t)(pct > 100ULL ? 100ULL : pct);
#endif
}

int64_t wing_fs_file_mtime(wing_bytes_ro path) {
    if (path.data == NULL || path.len <= 0 || path.len >= 1024) return -1;
    char pstr[1024];
    if (slice_to_cstr(path, pstr, sizeof(pstr)) != 0) return -1;
#ifdef _WIN32
    struct _stat64 st;
    if (_stat64(pstr, &st) != 0) return -1;
    return (int64_t)st.st_mtime;
#else
    struct stat st;
    if (stat(pstr, &st) != 0) return -1;
    return (int64_t)st.st_mtime;
#endif
}

#endif // !defined(__wasm__)

// ---- Cross-Platform Process Shutdown & Reload Signals ---------------------

#ifdef _WIN32
static void wing_win_crt_signal_handler(int sig) {
    (void)sig;
    g_wing_stop_requested = 1;
}

static BOOL WINAPI wing_win_console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        g_wing_stop_requested = 1;
        return TRUE;
    default:
        return FALSE;
    }
}

int32_t wing_install_shutdown_signals(void) {
    signal(SIGINT, wing_win_crt_signal_handler);
    signal(SIGTERM, wing_win_crt_signal_handler);
    if (!g_wing_signals_installed) {
        (void)SetConsoleCtrlHandler(wing_win_console_ctrl_handler, TRUE);
        g_wing_signals_installed = 1;
    }
    return 0;
}
#elif defined(__wasm__)
int32_t wing_install_shutdown_signals(void) { return 0; }
#else
static void wing_posix_stop_handler(int sig) {
    (void)sig;
    g_wing_stop_requested = 1;
}

static void wing_posix_reload_handler(int sig) {
    (void)sig;
    g_wing_reload_requested = 1;
}

int32_t wing_install_shutdown_signals(void) {
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = wing_posix_stop_handler;
    sigemptyset(&sa_stop.sa_mask);
    // Omit SA_RESTART so blocking accept/poll/epoll_wait wakes immediately with EINTR.
    sa_stop.sa_flags = 0;
    if (sigaction(SIGINT, &sa_stop, NULL) != 0) return -1;
    if (sigaction(SIGTERM, &sa_stop, NULL) != 0) return -1;

    struct sigaction sa_reload;
    memset(&sa_reload, 0, sizeof(sa_reload));
    sa_reload.sa_handler = wing_posix_reload_handler;
    sigemptyset(&sa_reload.sa_mask);
    sa_reload.sa_flags = SA_RESTART;
    (void)sigaction(SIGHUP, &sa_reload, NULL);

    g_wing_signals_installed = 1;
    return 0;
}
#endif

int32_t wing_shutdown_requested(void) { return g_wing_stop_requested != 0 ? 1 : 0; }

void wing_request_shutdown(void) { g_wing_stop_requested = 1; }

void wing_reset_shutdown_signals(void) {
    g_wing_stop_requested = 0;
    g_wing_reload_requested = 0;
}

int32_t wing_consume_reload_signal(void) {
    if (g_wing_reload_requested != 0) {
        g_wing_reload_requested = 0;
        return 1;
    }
    return 0;
}

// Compile-time host OS identifier matching Goose net_internal::TargetPlatform:
// 0 = Windows, 1 = Linux, 2 = Darwin/BSD, 3 = Unknown/WASM.
int32_t wing_host_platform(void) {
#if defined(__wasm__)
    return 3;
#elif defined(_WIN32)
    return 0;
#elif defined(__linux__)
    return 1;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) ||                     \
    defined(__DragonFly__)
    return 2;
#else
    return 3;
#endif
}
