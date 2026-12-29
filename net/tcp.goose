// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Cross-Platform TCP Socket Engine for goose-wing.
// Synchronous and non-blocking socket wrappers
// supporting live OS TCP connections over Windows Winsock2 and POSIX.
// ============================================================================
// Cross-Platform TCP & Unix Socket Engine (net/tcp.goose)
// ----------------------------------------------------------------------------
//   listen / accept / resolve_host_ips / connect_ip / connect_resolved
//     -> send{,2,v} / recv / epoll_* / sockopt / BackPressure async corking
//
// Usage:
//   let fd = net::tcp_connect("93.184.216.34", 80, 5000);
//   defer net::tcp_close(fd);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import os;
import core;
import .internal;
import .driver.rio_hs_internal;
import .driver.types;
import .wasm_loopback_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;

// Public signal C shims (shim/tcp.c)
extern fn request_shutdown() = "wing_request_shutdown";
extern fn reset_shutdown_signals() = "wing_reset_shutdown_signals";

// Module-local OS syscall C shims (shim/tcp.c)
extern fn native_nofile_limits(out_soft: i64&, out_hard: i64&) -> i32 = "wing_nofile_limits";
extern fn native_fdtable_reserve(prealloc_fds: i32, raise_nofile_max: i64) -> i64 = "wing_fdtable_reserve";
extern fn native_tcp_send_once(sock_fd: i64, data: const u8[:]) -> i32 = "wing_tcp_send_once";
extern fn native_pipe_create_sized(
    out_read_fd:  i64&,
    out_write_fd: i64&,
    size_bytes:   i32,
) -> i32 = "wing_pipe_create_sized";
extern fn native_tcp_splice_burst(
    src_fd:      i64,
    dst_fd:      i64,
    pipe_r:      i64,
    pipe_w:      i64,
    max_bytes:   i64,
    spill_dst:   u8[:],
    out_moved:   i64&,
    out_spilled: i64&,
) -> i32 = "wing_tcp_splice_burst";
extern fn native_tcp_connect_opts_begin_ex(
    src_ip:          const u8[:],
    dst_ip:          const u8[:],
    dst_port:        u16,
    so_mark:         u32,
    ttl:             i32,
    mss:             i32,
    rcvbuf:          i32,
    window_clamp:    i32,
    notsent_lowat:   u32,
    local_port_lo:   u16,
    local_port_hi:   u16,
    tcp_nodelay:     i32,
    ka_idle:         i32,
    ka_intvl:        i32,
    ka_cnt:          i32,
    user_timeout_ms: u32,
    out_state:       i32&,
    out_err:         i32&,
) -> i64 = "wing_tcp_connect_opts_begin_ex";
extern fn native_tcp_connect_bin(
    src_ip16:        const u8[:],
    src_family:      u8,
    dst_ip16:        const u8[:],
    dst_family:      u8,
    dst_port:        u16,
    so_mark:         u32,
    ttl:             i32,
    mss:             i32,
    rcvbuf:          i32,
    window_clamp:    i32,
    notsent_lowat:   u32,
    local_port_lo:   u16,
    local_port_hi:   u16,
    tcp_nodelay:     i32,
    ka_idle:         i32,
    ka_intvl:        i32,
    ka_cnt:          i32,
    user_timeout_ms: u32,
    out_state:       i32&,
    out_err:         i32&,
) -> i64 = "wing_tcp_connect_bin";
extern fn native_tcp_accept_bin(
    listener_fd:     i64,
    need_dst:        i32,
    out_peer_ip16:   u8[:],
    out_peer_family: u8&,
    out_peer_port:   u16&,
    out_dst_ip16:    u8[:],
    out_dst_family:  u8&,
    out_dst_port:    u16&,
) -> i64 = "wing_tcp_accept_bin";
extern fn native_tcp_accept_batch_bin(
    listener_fd:    i64,
    need_dst:       i32,
    out_fds:        i64[:],
    out_peer_ips:   u8[:],
    out_peer_fams:  u8[:],
    out_peer_ports: u16[:],
    out_dst_ips:    u8[:],
    out_dst_fams:   u8[:],
    out_dst_ports:  u16[:],
    out_stop_rc:    i32&,
) -> i32 = "wing_tcp_accept_batch_bin";
extern fn native_tcp_getsockname_bin(
    sock_fd:    i64,
    out_ip16:   u8[:],
    out_family: u8&,
    out_port:   u16&,
) -> i32 = "wing_tcp_getsockname_bin";
extern fn native_tcp_getpeername_bin(
    sock_fd:    i64,
    out_ip16:   u8[:],
    out_family: u8&,
    out_port:   u16&,
) -> i32 = "wing_tcp_getpeername_bin";
extern fn native_unix_seq_listen(path: const u8[:], backlog: i32) -> i64 = "wing_unix_seq_listen";
extern fn native_unix_seq_accept_nb(lfd: i64, out_peer_uid: u32&) -> i64 = "wing_unix_seq_accept_nb";
extern fn native_unix_seq_connect(path: const u8[:]) -> i64 = "wing_unix_seq_connect";
extern fn native_scm_send_fds(ufd: i64, meta: const u8[:], fds: const i32[:]) -> i32 = "wing_scm_send_fds";
extern fn native_scm_recv_fds(
    ufd:          i64,
    out_meta:     u8[:],
    out_fds:      i32[:],
    out_fd_count: i32&,
) -> i32 = "wing_scm_recv_fds";

// Parses an unsigned port in `1..65535` from `WING_PORT` (falling back to `GW_PORT`), or returns `default_port`.
fn get_env_port(default_port: u16) -> u16 {
    var val_buf: u8[>..] = [];
    if !env("WING_PORT", val_buf) || val_buf.len == 0 {
        val_buf.clear();
        if !env("GW_PORT", val_buf) || val_buf.len == 0 {
            return default_port;
        }
    }
    let parsed, ok = val_buf[..].parse_u32_dec();
    if ok && parsed > 0 && parsed < 65536 {
        return parsed as u16;
    }
    return default_port;
}

// Reads worker count in `1..128` from `WING_WORKERS`, or returns `max(default_workers, 1)`.
fn get_env_workers(default_workers: i64) -> i64 {
    var val_buf: u8[>..] = [];
    if env("WING_WORKERS", val_buf) && val_buf.len > 0 {
        let parsed, ok = val_buf[..].parse_i64_dec();
        if ok && parsed > 0 && parsed <= 128 {
            return parsed;
        }
    }
    return if default_workers > 0 { default_workers } else { 1 };
}

// Event flags for epoll multiplexer
const EPOLL_READ:         u32 = 1;
const EPOLL_WRITE:        u32 = 4;
const EPOLL_ERR:          u32 = 8;
const EPOLL_HUP:          u32 = 16;
const EPOLL_RDHUP:        u32 = 0x2000;
const EPOLL_EXCLUSIVE:    u32 = 0x10000000;
const EPOLL_ET:           u32 = 0x80000000;
const EPOLL_LISTENER_TAG: u64 = 0xFFFFFFFFFFFFFFFF;

// Dual-stack listener flags for `tcp_listen_dual`.
const LISTEN_FLAG_TRANSPARENT:  i32 = 1;
const LISTEN_FLAG_IPV6:         i32 = 2;
const LISTEN_FLAG_V6ONLY:       i32 = 4;
const LISTEN_FLAG_DEFER_ACCEPT: i32 = 8;
const LISTEN_FLAG_NODELAY:      i32 = 16;

// Dual-stack UDP flags for `udp_open_dual`.
const UDP_FLAG_IPV6:     i32 = 2;
const UDP_FLAG_FREEBIND: i32 = 4;
const UDP_FLAG_ECN:      i32 = 8;
const UDP_FLAG_PKTINFO:  i32 = 16;
const UDP_FLAG_V6ONLY:   i32 = 32;

// Queries current POSIX `RLIMIT_NOFILE` soft and hard descriptor limits.
fn nofile_limits(out_soft: i64&, out_hard: i64&) -> bool {
    out_soft = 0;
    out_hard = 0;
    guard !net_internal::g_is_wasm_target else { return false; }
    return native_nofile_limits(out_soft, out_hard) == 0;
}

// Raises `RLIMIT_NOFILE` up to `raise_nofile_max` (clamped by hard limit) and pre-expands the kernel
// fdtable to at least `prealloc_fds` before worker threads spawn, eliminating `synchronize_rcu()` accept stalls.
// Returns the reserved descriptor table size (>= 0), or -1 on error.
fn fdtable_reserve(prealloc_fds: i32, raise_nofile_max: i64 = 1048576) -> i64 {
    guard prealloc_fds >= 0 && raise_nofile_max >= 0 else { return -1; }
    if net_internal::g_is_wasm_target { return 0; }
    return native_fdtable_reserve(prealloc_fds, raise_nofile_max);
}

// Initializes socket subsystem (WSAStartup on Windows, virtual loopback on WASM).
fn tcp_init() -> bool {
    if !net_internal::g_tcp_initialized {
        net_internal::g_is_wasm_target = (net_internal::native_host_platform() == 3);
        let res = net_internal::native_tcp_init();
        if res == 0 {
            net_internal::g_tcp_initialized = true;
        }
        return res == 0;
    }
    return true;
}

// Cleans up socket subsystem.
fn tcp_cleanup() {
    if net_internal::g_tcp_initialized {
        net_internal::native_tcp_cleanup();
        net_internal::g_tcp_initialized = false;
    }
}

// Installs OS shutdown/reload signal handlers (SIGINT/SIGTERM on POSIX & ConsoleCtrl/CRT signals on Windows).
fn install_shutdown_signals() -> bool {
    return net_internal::native_install_shutdown_signals() == 0;
}

// Returns true once SIGINT, SIGTERM, or `request_shutdown()` has been triggered.
fn shutdown_requested() -> bool {
    return net_internal::native_shutdown_requested() != 0;
}

// Atomically reads and clears a pending SIGHUP reload signal (POSIX).
fn consume_reload_signal() -> bool {
    return net_internal::native_consume_reload_signal() != 0;
}

// Listens for incoming TCP connections on host:port.
// If port is 0, OS allocates an ephemeral port (retrieve with tcp_getsockname_port).
// Returns listening socket handle, or -1 on error.
fn tcp_listen(host: const u8[:], port: u16 = 0, backlog: i32 = 128) -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_listen(host, port, backlog);
    }
    return net_internal::native_tcp_listen(host, port, backlog);
}

// Listens on a Unix Domain Socket (AF_UNIX) path (uWebSockets us_socket_context_listen_unix pattern).
// Returns listening socket handle, or -1 on error.
fn tcp_listen_unix(path: const u8[:], backlog: i32 = 128) -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_listen(path, 0, backlog);
    }
    return net_internal::native_tcp_listen_unix(path, backlog);
}

// Connects to a Unix Domain Socket (AF_UNIX) path (uWebSockets us_socket_context_connect_unix pattern).
// Returns connected socket handle (> 0), or -1 on error.
fn tcp_connect_unix(path: const u8[:]) -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_connect(path, 0);
    }
    return net_internal::native_tcp_connect_unix(path);
}

// Adopts an externally accepted or inherited socket descriptor (uWebSockets us_adopt_accepted_socket pattern).
// Sets non-blocking mode, disables handle inheritance, and configures TCP_NODELAY & SO_KEEPALIVE.
// Returns sanitized socket handle, or -1 on error.
fn adopt_socket(raw_fd: i64) -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return if raw_fd > 0 { raw_fd } else { -1 };
    }
    return net_internal::native_adopt_socket(raw_fd);
}

// Retrieves the locally bound port for a socket.
fn tcp_getsockname_port(fd: i64) -> u16 {
    guard fd > 0 else { return 0; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_getsockname_port(fd);
    }
    return net_internal::native_tcp_getsockname_port(fd);
}

// Retrieves the connected peer IP address string for a socket; clears `out_ip` on failure.
fn tcp_get_peer_ip(fd: i64, out_ip: u8[..64]&) {
    out_ip.clear();
    guard fd > 0 else { return; }
    if net_internal::g_is_wasm_target {
        let _ = out_ip.try_set("127.0.0.1");
        return;
    }
    var raw: u8[64] = [0; 64];
    let n: i64 = net_internal::native_tcp_get_peer_ip(fd, raw[..]);
    if n > 0 && n <= 64 {
        let _ = out_ip.try_set(raw[..n]);
    }
}

// Accepts an incoming connection with an optional timeout in milliseconds.
// Returns accepted socket handle (> 0), 0 on timeout, or -1 on error.
fn tcp_accept(listener_fd: i64, timeout_ms: u32 = 0) -> i64 {
    guard listener_fd > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_accept(listener_fd);
    }
    return net_internal::native_tcp_accept(listener_fd, timeout_ms);
}

// Address family constraint for outbound TCP connections and DNS lookups in
// net/tcp.goose (tcp_connect_ex, resolve_host_ips, tcp_connect_ip,
// tcp_connect_resolved, tcp_connect_with_options). Mapped to native C integers
// by net_internal::ip_family_to_native_i32 (0=Auto, 1=Ipv4Only, 2=Ipv6Only),
// not OS AF_INET/AF_INET6 constants. Distinct from url::IpFamily (V4/V6).
// Default value is Auto.
enum IpFamily {
    // Allow either IPv4 or IPv6 addresses (dual-stack; native code 0).
    Auto,
    // Restrict resolution and dialing to IPv4 addresses only (native code 1).
    Ipv4Only,
    // Restrict resolution and dialing to IPv6 addresses only (native code 2).
    Ipv6Only,
}

// Connects to host:port with timeout_ms using default Auto IP family and no
// explicit local bind IP. Unlike tcp_connect_ip, this allows DNS resolution;
// unlike tcp_connect_resolved, it does not run an SSRF/allowlist callback.
// Returns connected socket handle (> 0), or -1 on error/timeout.
fn tcp_connect(host: const u8[:], port: u16, timeout_ms: u32 = 5000) -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_connect(host, port);
    }
    guard port != 0 else { return -1; }
    return net_internal::native_tcp_connect_ex(host, port, timeout_ms, 0, "");
}

// Connects to host:port with timeout, IpFamily filter, and optional local
// source bind IP. Like tcp_connect, it permits OS DNS resolution; prefer
// tcp_connect_resolved or tcp_connect_ip when SSRF or DNS-rebinding defense is
// required. Returns connected socket handle (> 0), or -1 on error/timeout.
fn tcp_connect_ex(
    host:            const u8[:],
    port:            u16,
    timeout_ms:      u32         = 5000,
    ip_family:       IpFamily    = IpFamily.Auto,
    local_bind_addr: const u8[:] = "",
) -> i64 {
    guard port != 0 else { return -1; }
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_connect(host, port);
    }
    let fam_i32 = net_internal::ip_family_to_native_i32(ip_family);
    return net_internal::native_tcp_connect_ex(host, port, timeout_ms, fam_i32, local_bind_addr);
}

// Resolves a hostname or numeric IP into up to 16 unique canonical IPv4/IPv6 strings via OS DNS.
// Clears `out_ips` on failure (transactional).
fn resolve_host_ips(
    host:      const u8[:],
    out_ips:   u8[..64][..16]&,
    ip_family: IpFamily = IpFamily.Auto,
) -> bool {
    var committed = false;
    defer if !committed { out_ips.clear(); };
    out_ips.clear();
    guard host.len > 0 && host.len < 256 else { return false; }
    tcp_init();

    var raw_buf: u8[1024] = [0; 1024];
    let fam_i32 = net_internal::ip_family_to_native_i32(ip_family);
    let n: i64 = net_internal::native_net_resolve_host(host, fam_i32, raw_buf[..]);
    guard n > 0 && n <= raw_buf.len else { return false; }

    var tok = goose_core::make_byte_tokenizer(raw_buf[..n], '\n');
    for _ in 1024 {
        let line, more = goose_core::token_next(tok);
        guard more else { break; }
        guard line.len > 0 else { continue; }
        var ip_entry: u8[..64] = [];
        guard ip_entry.try_set(line) else { return false; }
        if !out_ips.try_push(ip_entry) { break; }
    }
    guard out_ips.len > 0 else { return false; }
    committed = true;
    return true;
}

// Connects strictly to a numeric IPv4 or IPv6 literal without invoking DNS (TOCTOU DNS-rebinding safe).
// Rejects hostnames, "localhost", and empty strings. Returns connected socket (> 0) or -1.
fn tcp_connect_ip(
    ip:              const u8[:],
    port:            u16,
    timeout_ms:      u32         = 5000,
    ip_family:       IpFamily    = IpFamily.Auto,
    local_bind_addr: const u8[:] = "",
) -> i64 {
    guard ip.len > 0 && port != 0 else { return -1; }
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_connect(ip, port);
    }
    let fam_i32 = net_internal::ip_family_to_native_i32(ip_family);
    return net_internal::native_tcp_connect_ip(ip, port, timeout_ms, fam_i32, local_bind_addr);
}

// Resolves `host` once, validates every resolved IP via trailing block `F(ip, allowed)` fail-closed
// (`allowed` defaults to false on each IP), and connects strictly by numeric IP (`tcp_connect_ip`).
// Populates `out_connected_ip` on success; callers pass original `host` as explicit TLS SNI.
fn tcp_connect_resolved<F: fn(const u8[:], bool&)>(
    host:             const u8[:],
    port:             u16,
    out_connected_ip: u8[..64]&,
    timeout_ms:       u32         = 5000,
    ip_family:        IpFamily    = IpFamily.Auto,
    local_bind_addr:  const u8[:] = "",
) -> i64 {
    out_connected_ip.clear();
    guard host.len > 0 && port != 0 else { return -1; }

    var ips: u8[..64][..16] = [];
    guard resolve_host_ips(host, ips, ip_family) else { return -1; }

    // Fail-closed: reject the entire host if any resolved address is not explicitly allowed.
    for &ip in ips {
        var allowed = false;
        F(ip[..], &allowed);
        guard allowed else { return -1; }
    }
    for &ip in ips {
        let fd = tcp_connect_ip(ip[..], port, timeout_ms, ip_family, local_bind_addr);
        if fd > 0 {
            let _ = out_connected_ip.try_set(ip[..]);
            return fd;
        }
    }
    return -1;
}

// Initiates a non-blocking TCP connection (IPv4, IPv6, or DNS hostname).
// Sets `out_state` to 0 (connected immediately), 1 (in progress), or -1 (failed).
fn tcp_connect_begin(host: const u8[:], port: u16, out_state: i32&) -> i64 {
    guard host.len > 0 && port != 0 else {
        out_state = -1;
        return -1;
    }
    tcp_init();
    if net_internal::g_is_wasm_target {
        let fd = net_internal::wasm_tcp_connect(host, port);
        out_state = if fd > 0 { 0 } else { -1 };
        return fd;
    }
    return net_internal::native_tcp_connect_begin(host, port, out_state);
}

// Non-blocking readiness check for an in-progress TCP connect socket.
// Returns 0 when connected, 1 while still in progress, or -1 on error/refusal.
fn tcp_connect_poll(fd: i64) -> i32 {
    guard fd > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return if net_internal::wasm_slot_valid(fd) { 0 } else { -1 };
    }
    return net_internal::native_tcp_connect_poll(fd);
}

// Sends bytes over TCP socket.
// Returns bytes sent (> 0), or -1 on error.
fn tcp_send(fd: i64, data: const u8[:]) -> i32 {
    guard fd > 0 && data.len > 0 else { return 0; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_send(fd, data);
    }
    if net_internal::rio_hs_is_active(fd) {
        return net_internal::rio_hs_send(fd, data);
    }
    return net_internal::native_tcp_send(fd, data);
}

// Performs a single non-blocking TCP send syscall without looping after partial writes.
// Returns bytes sent (> 0), 0 if `data` is empty, -2 on WouldBlock/EAGAIN, or -1 on error.
fn tcp_send_once(fd: i64, data: const u8[:]) -> i32 {
    guard data.len > 0 else { return 0; }
    guard fd > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_send(fd, data);
    }
    if net_internal::rio_hs_is_active(fd) {
        return net_internal::rio_hs_send(fd, data);
    }
    return native_tcp_send_once(fd, data);
}

// Sends two slices (e.g. HTTP headers and body) in a single syscall via vectored I/O (WSASend / writev).
// Eliminates buffer concatenation in user space, matching uWebSockets bsd_write2.
// Returns bytes sent (> 0), or -1 on error.
fn tcp_send2(fd: i64, hdr: const u8[:], payload: const u8[:]) -> i32 {
    guard fd > 0 else { return 0; }
    if payload.len == 0 {
        return tcp_send(fd, hdr);
    }
    if hdr.len == 0 {
        return tcp_send(fd, payload);
    }
    if net_internal::g_is_wasm_target {
        let s1 = net_internal::wasm_tcp_send(fd, hdr);
        guard s1 == (hdr.len as i32) else { return s1; }
        let s2 = net_internal::wasm_tcp_send(fd, payload);
        guard s2 > 0 else { return s1; }
        return min(goose_core::add_sat_i64(s1, s2), 2147483647) as i32;
    }
    if net_internal::rio_hs_is_active(fd) {
        let s1 = net_internal::rio_hs_send(fd, hdr);
        guard s1 == (hdr.len as i32) else { return s1; }
        let s2 = net_internal::rio_hs_send(fd, payload);
        guard s2 > 0 else { return s1; }
        return min(goose_core::add_sat_i64(s1, s2), 2147483647) as i32;
    }
    return net_internal::native_tcp_send2(fd, hdr, payload);
}

// Sends an IoVecArray of up to 16 chunks over TCP socket using zero-allocation scatter/gather.
// Dispatches to native tcp_send2 and tcp_send, updating arr with iovec_consume on partial writes.
// Returns total bytes sent, 0 if empty/no-op, or -1 on error.
fn tcp_sendv(fd: i64, arr: core::IoVecArray&) -> i32 {
    guard fd > 0 else { return 0; }
    let count = arr.iovec_count();
    guard count > 0 else { return 0; }
    if count == 1 { return net_internal::tcp_sendv_one(fd, arr); }
    if count == 2 { return net_internal::tcp_sendv_two(fd, arr); }
    return net_internal::tcp_sendv_multi(fd, arr);
}

// Global shared 64 KB receive loop buffer (LIBUS_RECV_BUFFER_LENGTH = 65536) in .bss
// Eliminates the 4 KB stack memset [0; 4096] on every single recv call.
const RECV_BUFFER_CAP: i64 = 65536;

// Receives bytes from TCP socket directly into the provided destination slice (zero-copy, zero-heap).
// Returns bytes received (> 0), 0 on clean EOF, -2 on timeout, or -1 on error.
fn tcp_recv_slice(fd: i64, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard fd > 0 && dst.len > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_recv(fd, dst, false);
    }
    if net_internal::rio_hs_is_active(fd) {
        return net_internal::rio_hs_recv(fd, dst, timeout_ms);
    }
    return net_internal::native_tcp_recv(fd, dst, timeout_ms);
}

// Receives bytes directly into the caller-provided receive buffer without allocating or zeroing stack memory.
// Returns (bytes_received, readable_slice).
fn tcp_recv_shared(fd: i64, buf: u8[..65536]&, max_len: i32 = 65536, timeout_ms: u32 = 5000) -> i32, const u8[:] {
    guard fd > 0 else { return -1, ""; }
    let eff_max = min(RECV_BUFFER_CAP as i32, max(1, max_len));
    net_internal::ensure_shared_buf_len(buf, eff_max);
    let eff = min(eff_max as i64, buf.len);
    guard eff > 0 else { return -1, ""; }
    let recvd = tcp_recv_slice(fd, buf[..eff], timeout_ms);
    if recvd > 0 {
        let r = min(recvd as i64, eff);
        guard r > 0 && r <= buf.len else { return -1, ""; }
        return recvd, buf[..r];
    }
    return recvd, "";
}

// Receives bytes from TCP socket into a local stack buffer and appends to out.
// Returns:
//   > 0 : bytes received
//     0 : peer closed connection cleanly (EOF / FIN)
//    -2 : read timeout expired
//    -1 : socket error (e.g. connection reset)
fn tcp_recv<B>(fd: i64, out: B&, max_len: i32 = 4096, timeout_ms: u32 = 5000) -> i32 {
    guard fd > 0 else { return -1; }
    let avail = goose_core::sub_sat_i64(out.cap, out.len);
    guard avail > 0 else { return -1; }
    var buf: u8[16384] = [0; 16384];
    let req_max = min(16384, max(1, max_len)) as i64;
    let eff_max = min(req_max, avail);
    guard eff_max > 0 && eff_max <= buf.len else { return -1; }
    let recvd = tcp_recv_slice(fd, buf[..eff_max], timeout_ms);
    if recvd > 0 {
        let copy_len = min(recvd as i64, eff_max);
        guard copy_len > 0 && copy_len <= buf.len else { return recvd; }
        out.append(buf[..copy_len]);
        return copy_len as i32;
    }
    return recvd;
}

// Closes socket handle.
fn tcp_close(fd: i64) {
    guard fd > 0 else { return; }
    if net_internal::g_is_wasm_target {
        net_internal::wasm_tcp_close(fd);
        return;
    }
    net_internal::native_tcp_close(fd);
}

// Abruptly terminates the TCP connection with an immediate TCP RST segment (RFC 1122 Section 4.2.2.13).
// Discards all unsent/unreceived data and bypasses TIME_WAIT state.
fn tcp_abort(fd: i64) -> bool {
    guard fd > 0 else { return false; }
    tcp_set_linger(fd, true, 0);
    tcp_close(fd);
    return true;
}

// Channel shutdown modes
const SHUT_RD:   i32 = 0;
const SHUT_WR:   i32 = 1;
const SHUT_RDWR: i32 = 2;

// Shuts down socket send/receive channels.
fn tcp_shutdown(fd: i64, how: i32 = SHUT_WR) -> bool {
    guard fd > 0 else { return false; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_shutdown(fd, how);
    }
    return net_internal::native_tcp_shutdown(fd, how) == 0;
}

// Configures SO_LINGER on socket (RFC 1122 Section 4.2.2.13).
fn tcp_set_linger(fd: i64, onoff: bool, linger_sec: i32 = 0) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_linger(fd, if onoff { 1 } else { 0 }, linger_sec) == 0;
}

// Configures TCP_NODELAY (Nagle algorithm bypass) on socket.
fn tcp_set_nodelay(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_nodelay(fd, if enable { 1 } else { 0 }) == 0;
}

// Configures SO_REUSEADDR on socket.
fn tcp_set_reuseaddr(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_reuseaddr(fd, if enable { 1 } else { 0 }) == 0;
}

// Configures SO_REUSEPORT on socket (Linux / FreeBSD).
fn tcp_set_reuseport(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_reuseport(fd, if enable { 1 } else { 0 }) == 0;
}

// Configures TCP_DEFER_ACCEPT to eliminate context switches on empty connections.
fn tcp_set_defer_accept(fd: i64, timeout_sec: i32 = 1) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_defer_accept(fd, timeout_sec) == 0;
}

// Configures TCP_USER_TIMEOUT (e.g. 5000ms) to abort dead peers in 5s instead of 15m.
fn tcp_set_user_timeout(fd: i64, timeout_ms: u32 = 5000) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_user_timeout(fd, timeout_ms) == 0;
}

// Configures aggressive SO_KEEPALIVE profile with strict boundary validation (RFC 1122 Section 4.2.3.6).
// Limits: idle_sec in 1..7200, intvl_sec in 1..300, cnt in 1..127.
fn tcp_set_keepalive(fd: i64, idle_sec: i32 = 1, intvl_sec: i32 = 11, cnt: i32 = 3) -> bool {
    guard fd > 0 else { return false; }
    guard idle_sec >= 1 && idle_sec <= 7200 else { return false; }
    guard intvl_sec >= 1 && intvl_sec <= 300 else { return false; }
    guard cnt >= 1 && cnt <= 127 else { return false; }
    return net_internal::native_tcp_set_keepalive_params(fd, idle_sec, intvl_sec, cnt) == 0;
}

// Limits SYN retransmissions on connect to abort unreachable hosts quickly.
fn tcp_set_syn_retries(fd: i64, count: i32 = 3) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_syn_retries(fd, count) == 0;
}

// RFC 7413 Section 5.1: TCP Fast Open Server Configuration - Default TFO queue length
const TCP_FASTOPEN_DEFAULT_QLEN: i32 = 512;
// RFC 7413 Section 5.2: TCP Fast Open Client Operation - MSG_FASTOPEN flag for sendto
const MSG_FASTOPEN: i32 = 0x20000000;

// RFC 7413 Section 5.1: TCP Fast Open Server Configuration - Enables TFO on listening socket
fn tcp_set_fastopen(fd: i64, qlen: i32 = TCP_FASTOPEN_DEFAULT_QLEN) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_fastopen(fd, qlen) == 0;
}

// RFC 7413 Section 5.2: TCP Fast Open Client Operation - Sends initial data payload with SYN
fn tcp_send_fastopen(fd: i64, data: const u8[:]) -> i32 {
    guard fd > 0 && data.len > 0 else { return 0; }
    return net_internal::native_tcp_send_fastopen(fd, data);
}

// RFC 7413 Section 5.2: TCP Fast Open Client Operation - Sends SYN + payload via sendto on unconnected socket
fn tcp_send_fastopen_to(fd: i64, host: const u8[:], port: u16, data: const u8[:]) -> i32 {
    guard fd > 0 && host.len > 0 && port > 0 && data.len > 0 else { return -1; }
    return net_internal::native_tcp_send_fastopen_to(fd, host, port, data);
}

// RFC 3168 Section 5: The ECN Field in IP - Extracts 2-bit ECN codepoint from IP TOS octet
inline fn ecn_from_tos(tos: u8) -> u8 {
    return tos & rfc::ECN_MASK;
}

// RFC 3168 Section 5: The ECN Field in IP - Checks whether IP TOS indicates ECN capability (ECT(0) or ECT(1))
inline fn ecn_is_capable(tos: u8) -> bool {
    let cp = tos & rfc::ECN_MASK;
    return cp == rfc::ECN_ECT_0 || cp == rfc::ECN_ECT_1;
}

// RFC 3168 Section 5: The ECN Field in IP - Checks whether IP TOS indicates Congestion Experienced (CE)
inline fn ecn_is_congestion_experienced(tos: u8) -> bool {
    return (tos & rfc::ECN_MASK) == rfc::ECN_CE;
}

// RFC 3168 Section 6.1.1: ECN-Capable TCP - Configures IP_TOS octet on IPv4 socket
fn tcp_set_tos(fd: i64, tos: u8) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_tos(fd, tos) == 0;
}

// RFC 3168 Section 6.1.1: ECN-Capable TCP - Configures IPV6_TCLASS octet on IPv6 socket
fn tcp_set_ipv6_tclass(fd: i64, tclass: u8) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_tclass(fd, tclass) == 0;
}

// RFC 3168 Section 6.1.1: ECN-Capable TCP - Configures ECN codepoint on IPv4 socket
fn tcp_set_ecn(fd: i64, codepoint: u8) -> bool {
    guard fd > 0 && codepoint <= rfc::ECN_MASK else { return false; }
    return net_internal::native_tcp_set_tos(fd, codepoint) == 0;
}

// Retrieves number of unsent / unacknowledged bytes in socket write queue (tcpi_notsent_bytes).
fn tcp_get_notsent_bytes(fd: i64) -> i64 {
    guard fd > 0 else { return 0; }
    return net_internal::native_tcp_get_notsent_bytes(fd);
}

// Retrieves number of immediately readable bytes in socket receive queue.
fn tcp_get_readable_bytes(fd: i64) -> i64 {
    guard fd > 0 else { return 0; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_get_readable_bytes(fd);
    }
    return net_internal::native_tcp_get_readable_bytes(fd);
}

// Flushes buffered data from CorkBuffer directly to TCP socket.
// Returns bytes sent, or -1 on socket error.
fn tcp_flush_cork(fd: i64, cb: core::CorkBuffer&) -> i32 {
    let pending = cb.cork_pending();
    guard fd > 0 && pending > 0 else { return 0; }
    let sent = tcp_send(fd, cb.cork_as_slice());
    if sent > 0 {
        cb.cork_consume(sent);
    }
    return sent;
}

// ---- uWebSockets AsyncSocket BackPressure & Zero-Copy Cork Transition Engine

// Bounded zero-allocation backpressure queue for outbound socket traffic.
// Matches uWebSockets AsyncSocketData / BackPressure amortized compaction pattern.
struct BackPressure {
    data:              u8[..65536] = [],
    pending_cork:      u8[..16384] = [],
    pending_removal:   i64         = 0,
    total_buffered:    u64         = 0,
    total_drained:     u64         = 0,
    drop_count:        u64         = 0,
    shutdown_pending:  bool        = false,
    write_shut:        bool        = false,
    peer_fin_received: bool        = false,
    closed:            bool        = false,
}

fn backpressure_len(bp: const BackPressure&) -> i64 {
    return goose_core::sub_sat_i64(bp.data.len, bp.pending_removal);
}

// Queries whether outbound flow control is active (unsent data buffered in backpressure).
fn tcp_is_flow_controlled(bp: const BackPressure&) -> bool {
    return backpressure_len(bp) > 0;
}

fn backpressure_clear(bp: BackPressure&) {
    bp.data.clear();
    bp.pending_removal = 0;
}

// Appends data to the backpressure buffer, performing compaction if pending_removal > 0
fn backpressure_append(bp: BackPressure&, bytes: const u8[:]) -> bool {
    guard bytes.len > 0 else { return true; }

    if goose_core::add_sat_i64(bp.data.len, bytes.len) > bp.data.cap {
        net_internal::backpressure_compact(bp);
    }

    guard bp.data.try_append(bytes) else {
        bp.drop_count = goose_core::add_sat_u64(bp.drop_count, 1);
        return false;
    }

    bp.total_buffered = goose_core::add_sat_u64(bp.total_buffered, bytes.len as u64);
    return true;
}

// Three-level prioritized async write matching uWebSockets AsyncSocket::write:
// 1. If backpressure exists, drain it first.
// 2. If no backpressure and cork fits, buffer directly in CorkBuffer (zero-copy into shared reactor buffer).
// 3. Otherwise flush cork and send directly via syscall. Any unsent remainder spills into BackPressure.
// Returns (bytes_written, needs_writable_poll).
fn async_socket_write(
    fd:         i64,
    cork:       core::CorkBuffer&,
    bp:         BackPressure&,
    data:       const u8[:],
    optionally: bool = false,
) -> i32, bool {
    guard fd > 0 && !bp.closed else { return 0, false; }
    guard !bp.write_shut && !bp.shutdown_pending else {
        bp.drop_count = goose_core::add_sat_u64(bp.drop_count, 1);
        return 0, false;
    }

    let written_bp, poll_bp, handled_bp = net_internal::async_write_drain_existing(fd, bp, data, optionally);
    guard !handled_bp else { return written_bp, poll_bp; }

    guard data.len > 0 else { return 0, false; }

    if data.len <= cork.cork_available() {
        cork.cork_write_exact(data);
        return data.len as i32, false;
    }

    let written_cork, poll_cork, handled_cork = net_internal::async_write_spill_cork(fd, cork, bp, data, optionally);
    guard !handled_cork else { return written_cork, poll_cork; }

    return net_internal::async_write_direct(fd, bp, data, optionally);
}

// Uncorks the socket and flushes cork buffer while strictly preserving FIFO stream order.
// If backpressure is already active, cork data is appended behind backpressure without out-of-order sending.
// Returns (bytes_written, needs_writable_poll).
fn async_socket_uncork(fd: i64, cork: core::CorkBuffer&, bp: BackPressure&) -> i32, bool {
    guard fd > 0 && !bp.closed else { return 0, false; }

    var total_sent: i64 = 0;

    // 1. Drain existing backpressure first to maintain strict TCP FIFO stream ordering
    if backpressure_len(bp) > 0 {
        let sent_bp = tcp_send(fd, net_internal::backpressure_data(bp));
        if sent_bp < 0 && sent_bp != -2 {
            return -1, false;
        }
        if sent_bp > 0 {
            net_internal::backpressure_erase(bp, sent_bp);
            total_sent = goose_core::add_sat_i64(total_sent, sent_bp);
        }
    }

    // 2. If backpressure is still active, append cork to backpressure without sending ahead of it
    if backpressure_len(bp) > 0 {
        guard net_internal::uncork_spill_to_bp(cork, bp) else {
            return -1, true;
        }
        return total_sent as i32, true;
    }

    // 3. Backpressure is clear; flush cork buffer directly to socket
    let sent_cork, needs_poll = net_internal::uncork_flush_direct(fd, cork, bp);
    guard sent_cork >= 0 else {
        return sent_cork, needs_poll;
    }
    return goose_core::add_sat_i64(total_sent, sent_cork) as i32, needs_poll;
}

// Drains backpressure queue upon writable event (POLL_WRITE).
// If a shutdown was deferred, executes tcp_shutdown(SHUT_WR) once the queue is fully drained.
// On WouldBlock (-2), preserves queued data and returns (0, false); on hard I/O error,
// aborts socket and clears backpressure to prevent poll deadlock (RFC 1122 §4.2.2.13).
// Returns (bytes_drained, is_fully_empty).
fn async_socket_drain(fd: i64, bp: BackPressure&) -> i32, bool {
    guard fd > 0 && !bp.closed else { return 0, true; }
    net_internal::promote_pending_cork_to_bp(bp);
    let bp_active = backpressure_len(bp);
    guard bp_active > 0 else {
        net_internal::check_execute_deferred_shutdown(fd, bp);
        return 0, true;
    }

    let sent = tcp_send(fd, net_internal::backpressure_data(bp));
    if sent == -2 {
        return 0, false;
    }
    if sent < 0 {
        async_socket_abort(fd, bp);
        return sent, true;
    }
    if sent > 0 {
        net_internal::backpressure_erase(bp, sent);
    }

    net_internal::promote_pending_cork_to_bp(bp);
    let is_empty = backpressure_len(bp) == 0 && bp.pending_cork.len == 0;
    if is_empty {
        net_internal::check_execute_deferred_shutdown(fd, bp);
    }
    return sent, is_empty;
}

// Initiates graceful shutdown of socket write side (SHUT_WR / SD_SEND).
// If backpressure is active, defers shutdown until queue is completely drained (uSockets #148 / Go #82375).
// If peer FIN was already received, both directions are terminated; completes full socket teardown (RFC 9293 §3.5).
// Returns (did_shutdown_now, is_deferred).
fn async_socket_shutdown(fd: i64, bp: BackPressure&, cork: core::CorkBuffer&) -> bool, bool {
    guard fd > 0 && !bp.closed else { return false, false; }
    guard !bp.write_shut else { return true, false; }

    if cork.cork_pending() > 0 {
        let uncork_sent, uncork_poll = async_socket_uncork(fd, cork, bp);
        guard uncork_sent >= 0 || uncork_poll else { return false, false; }
        net_internal::stash_remaining_cork_for_shutdown(cork, bp);
    }

    guard backpressure_len(bp) == 0 && bp.pending_cork.len == 0 && cork.cork_pending() == 0 else {
        bp.shutdown_pending = true;
        return false, true;
    }

    let ok = tcp_shutdown(fd, SHUT_WR);
    bp.write_shut = true;
    bp.shutdown_pending = false;
    if bp.peer_fin_received && !bp.closed {
        bp.closed = true;
        tcp_close(fd);
    }
    return ok, false;
}

// Records peer half-close (FIN received) in socket state (Go #18527, RFC 9293 Section 3.5).
// If local write direction is already shut down, the connection is fully closed; tears down socket FD once.
// Defense(tcp-halfclose-teardown): Closes fd only after both peer FIN and write shutdown complete
// and clears backpressure on write error to stop spin (RFC 9293 Section 3.5).
fn async_socket_on_peer_fin(fd: i64, bp: BackPressure&) {
    bp.peer_fin_received = true;
    if bp.write_shut && !bp.closed && fd > 0 {
        bp.closed = true;
        tcp_close(fd);
    }
}

// Discards all queued backpressure and abruptly terminates socket with a TCP RST (RFC 1122 Section 4.2.2.13).
fn async_socket_abort(fd: i64, bp: BackPressure&) -> bool {
    guard fd > 0 && !bp.closed else { return false; }
    backpressure_clear(bp);
    bp.pending_cork.clear();
    bp.shutdown_pending = false;
    bp.write_shut = true;
    bp.closed = true;
    return tcp_abort(fd);
}

// Closes the socket conforming strictly to RFC 1122 Section 4.2.2.13.
// If unread bytes remain in the receive queue, triggers an abortive RST close to signal data loss.
// Otherwise performs clean socket close (idempotent via `bp.closed`).
fn async_socket_close(fd: i64, bp: BackPressure&) -> bool {
    guard fd > 0 && !bp.closed else { return false; }
    let unread = tcp_get_readable_bytes(fd);
    if unread > 0 {
        return async_socket_abort(fd, bp);
    }
    backpressure_clear(bp);
    bp.pending_cork.clear();
    bp.shutdown_pending = false;
    bp.write_shut = true;
    bp.closed = true;
    tcp_close(fd);
    return true;
}

// Receives data directly into a PipeBuffer without intermediate scratch copies.
// Returns bytes read (> 0), 0 on clean EOF, -2 on timeout, or -1 on error.
fn tcp_recv_pipe(fd: i64, pipe: core::PipeBuffer&, min_span: i64 = 4096, timeout_ms: u32 = 5000) -> i32 {
    guard fd > 0 else { return -1; }
    let span, err = pipe.get_write_span(min_span);
    if err != core::IoError.None {
        return -1;
    }
    let recvd = net_internal::native_tcp_recv(fd, span, timeout_ms);
    if recvd > 0 {
        pipe.commit_write(recvd);
    }
    return recvd;
}

// Configures socket non-blocking mode.
fn tcp_set_nonblocking(fd: i64, nonblocking: bool = true) -> bool {
    guard fd > 0 else { return false; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_set_nonblocking(fd, nonblocking);
    }
    return net_internal::native_tcp_set_nonblocking(fd, if nonblocking { 1 } else { 0 }) == 0;
}

// Sets TCP_QUICKACK (Linux delayed ACK bypass) to eliminate 40ms delayed ACK stalls.
fn tcp_set_quickack(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_quickack(fd, if enable { 1 } else { 0 }) == 0;
}

// Sets TCP_CORK (Linux) to coalesce frames at the kernel TCP stack level.
fn tcp_set_cork(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_tcp_set_cork(fd, if enable { 1 } else { 0 }) == 0;
}

// Accepts an incoming connection in non-blocking mode.
// Returns socket handle (> 0), -1 on EAGAIN, -3 on EMFILE/ENFILE/ENOBUFS/ENOMEM,
// -4 on ECONNABORTED/EPROTO/EINTR, or -2 on other errors.
fn tcp_accept_nonblocking(listener_fd: i64) -> i64 {
    guard listener_fd > 0 else { return -2; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_accept(listener_fd);
    }
    return net_internal::native_tcp_accept_nonblocking(listener_fd);
}

// Receives bytes from non-blocking socket into out buffer without zeroing memory.
// Returns:
//   > 0 : bytes received
//     0 : peer closed connection cleanly (EOF / FIN)
//    -2 : WouldBlock / EAGAIN (no data ready right now)
//    -1 : socket error / connection reset
fn tcp_recv_nonblocking<B>(fd: i64, out: B&) -> i32 {
    guard fd > 0 else { return -1; }
    let avail = goose_core::sub_sat_i64(out.cap, out.len);
    guard avail > 0 else { return -1; }
    var buf: u8[16384] = [0; 16384];
    let eff_max = min(16384, avail);
    guard eff_max > 0 && eff_max <= buf.len else { return -1; }
    let recvd = tcp_recv_slice(fd, buf[..eff_max], 0);
    if recvd > 0 {
        let copy_len = min(recvd as i64, eff_max);
        guard copy_len > 0 && copy_len <= buf.len else { return recvd; }
        out.append(buf[..copy_len]);
        return copy_len as i32;
    }
    return recvd;
}

// Receives bytes from non-blocking socket directly into destination slice.
fn tcp_recv_nonblocking_slice(fd: i64, dst: u8[:]) -> i32 {
    return tcp_recv_slice(fd, dst, 0);
}

// Creates an epoll/reactor handle (native epoll_create1 on Linux, WSAPoll on Windows).
fn epoll_create() -> i64 {
    tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_epoll_create();
    }
    return net_internal::native_epoll_create();
}

// Registers a socket descriptor in the epoll multiplexer.
fn epoll_add(epfd: i64, sock_fd: i64, events: u32 = EPOLL_READ, udata: u64 = 0) -> bool {
    guard epfd >= 0 && sock_fd > 0 else { return false; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_epoll_add(epfd, sock_fd, events, udata);
    }
    return net_internal::native_epoll_add(epfd, sock_fd, events, udata) == 0;
}

// Modifies interest flags for a registered socket descriptor.
fn epoll_mod(epfd: i64, sock_fd: i64, events: u32, udata: u64) -> bool {
    guard epfd >= 0 && sock_fd > 0 else { return false; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_epoll_mod(epfd, sock_fd, events, udata);
    }
    return net_internal::native_epoll_mod(epfd, sock_fd, events, udata) == 0;
}

// Removes a socket descriptor from the epoll multiplexer.
fn epoll_del(epfd: i64, sock_fd: i64) -> bool {
    guard epfd >= 0 && sock_fd > 0 else { return false; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_epoll_del(epfd, sock_fd);
    }
    return net_internal::native_epoll_del(epfd, sock_fd) == 0;
}

// Waits for I/O events on the epoll multiplexer.
// Clears and populates out_fds and out_udata with ready event descriptors and udata tags.
// Returns event count (>= 0), -4 on EINTR, or -1 on error (e.g. EBADF).
fn epoll_wait<F, U>(epfd: i64, out_fds: F&, out_udata: U&, timeout_ms: i32 = -1) -> i32 {
    guard epfd >= 0 else { return -1; }
    out_fds.clear();
    out_udata.clear();
    var raw_fds:   i64[256] = [0; 256];
    var raw_udata: u64[256] = [0; 256];
    let n = net_internal::epoll_wait_direct(epfd, raw_fds[..], raw_udata[..], timeout_ms);
    guard n > 0 else { return n; }
    let limit = min(min(n as i64, 256), min(out_fds.cap, out_udata.cap));
    guard limit > 0 && limit <= raw_fds.len else { return 0; }
    out_fds.append(raw_fds[..limit]);
    out_udata.append(raw_udata[..limit]);
    return limit as i32;
}

// Waits for up to 1024 epoll readiness events directly into caller slices without intermediate copies.
// `out_events` receives normalized masks (`core::POLL_READ=1`, `POLL_WRITE=2`, `POLL_ERROR=4`, `POLL_HANGUP=8`).
// Returns event count (>= 0), -4 on EINTR, or -1 on error (e.g. EBADF).
fn epoll_wait_events(
    epfd:       i64,
    out_udata:  u64[:],
    out_events: u32[:],
    timeout_ms: i32 = -1,
) -> i32 {
    guard epfd >= 0 else { return -1; }
    guard out_udata.len > 0 && out_events.len > 0 else { return 0; }
    var empty_fds: i64[0] = [];
    return net_internal::epoll_wait_events_direct(epfd, empty_fds[..], out_udata, out_events, timeout_ms);
}

// Closes epoll/reactor handle.
fn epoll_close(epfd: i64) {
    guard epfd >= 0 else { return; }
    if net_internal::g_is_wasm_target {
        net_internal::wasm_epoll_close(epfd);
        return;
    }
    net_internal::native_epoll_close(epfd);
}

// Computes physical-first CPU core index (`0, 2, 4, ...` then odd SMT threads) to avoid sibling sharing.
fn calc_smt_physical_cpu(cpu_id: i64, total_cpus: i64) -> i64 {
    guard cpu_id >= 0 && total_cpus > 0 else { return 0; }
    let logical = cpu_id % total_cpus;
    guard total_cpus > 1 else { return logical; }
    let phys = total_cpus / 2;
    let target = if logical < phys { logical * 2 } else { (logical - phys) * 2 + 1 };
    return target % total_cpus;
}

// Pins calling thread to the `(cpu_id % allowed_count)`-th CPU allowed by the current affinity mask.
// Respects cgroup/`taskset` allowed CPUs via `sched_getaffinity` and `CPU_ALLOC` on Linux.
fn set_cpu_affinity(cpu_id: i64) -> bool {
    guard cpu_id >= 0 else { return false; }
    return net_internal::native_set_cpu_affinity(cpu_id) == 0;
}

// Binds listener incoming socket queue to a specific CPU core ID (or `-1` to clear) via `SO_INCOMING_CPU`.
fn tcp_set_incoming_cpu(sock_fd: i64, cpu_id: i64) -> bool {
    guard sock_fd > 0 && cpu_id >= -1 else { return false; }
    guard net_internal::detect_target_platform() == net_internal::TargetPlatform.Linux else {
        return true;
    }
    return net_internal::native_tcp_set_incoming_cpu(sock_fd, cpu_id) == 0;
}

// Deterministic O(1) connection slot index allocator for reactor loops.
// Bounded to 4096 slots without dynamic heap allocations.
const FREE_SLOT_STACK_CAP: i64 = 4096;

struct FreeSlotStack {
    indices:  u16[4096] = [0; 4096],
    top:      i64       = 0,
    capacity: i64       = 4096,
}

// Pre-populates the stack so slot 0 is popped first.
fn init_free_slots(stack: FreeSlotStack&, count: i64) {
    let n = min(max(count, 0), FREE_SLOT_STACK_CAP);
    stack.top = n;
    stack.capacity = n;
    guard n > 0 && n <= stack.indices.len else { return; }
    let last = n - 1;
    for i in n {
        stack.indices[i] = (last - i) as u16;
    }
}

// Pops next free slot index in O(1). Returns -1 if no slots available.
fn pop_free_slot(stack: FreeSlotStack&) -> i64 {
    let top = stack.top;
    guard top > 0 && top <= FREE_SLOT_STACK_CAP else { return -1; }
    let next_top = top - 1;
    guard next_top >= 0 && next_top < stack.indices.len else { return -1; }
    stack.top = next_top;
    return stack.indices[next_top];
}

// Restores slot index back into the free stack in O(1).
fn push_free_slot(stack: FreeSlotStack&, slot: i64) -> bool {
    let top = stack.top;
    guard slot >= 0 && slot < stack.capacity && top >= 0 &&
          top < stack.capacity && top < stack.indices.len else { return false; }
    stack.indices[top] = slot as u16;
    stack.top = top + 1;
    return true;
}

// Bounded zero-allocation backpressure slot for non-blocking reactor connection.
// Buffers partial socket writes when send() returns EAGAIN/EWOULDBLOCK.
struct BackpressureSlot {
    buf:       u8[16384] = [0; 16384],
    len:       i64       = 0,
    offset:    i64       = 0,
    is_active: bool      = false,
}

// Resets the backpressure slot state.
fn clear_backpressure_slot(bp: BackpressureSlot&) {
    bp.len = 0;
    bp.offset = 0;
    bp.is_active = false;
}

// Buffers unsent payload bytes when socket send() cannot complete immediately.
// Returns true if buffered, false if unsent data exceeds 16384 buffer capacity.
fn buffer_backpressure(bp: BackpressureSlot&, unsent: const u8[:]) -> bool {
    guard unsent.len > 0 && unsent.len <= bp.buf.len else { return false; }
    bp.buf[..unsent.len].copy_from(unsent);
    bp.len = unsent.len;
    bp.offset = 0;
    bp.is_active = true;
    return true;
}

// Drains pending backpressure bytes to sock_fd.
// Returns (bytes_written, is_fully_drained).
fn drain_backpressure(bp: BackpressureSlot&, sock_fd: i64) -> i64, bool {
    guard bp.is_active else { return 0, true; }
    guard bp.offset >= 0 && bp.offset < bp.len && bp.len <= bp.buf.len else {
        clear_backpressure_slot(bp);
        return 0, true;
    }
    guard sock_fd > 0 else { return -1, false; }
    let pending = bp.buf[bp.offset..bp.len];
    let sent = tcp_send(sock_fd, pending);
    guard sent > 0 else { return sent, false; }
    bp.offset = goose_core::add_sat_i64(bp.offset, sent);
    guard bp.offset >= bp.len else { return sent, false; }
    clear_backpressure_slot(bp);
    return sent, true;
}

// ---- Dual-stack TCP/UDP, transparent proxy, kernel splice, and host utils --

// Compact binary IPv4/IPv6 endpoint (16-byte network-order IP, host-order port, family 4 or 6).
struct BinEndpoint {
    ip:     u8[16] = [0; 16],
    port:   u16    = 0,
    family: u8     = 0,
}

// Listens on an IPv4 or IPv6 address (flags: LISTEN_FLAG_TRANSPARENT=1, IPV6=2, V6ONLY=4, DEFER_ACCEPT=8, NODELAY=16).
fn tcp_listen_dual(
    host:    const u8[:],
    port:    u16,
    backlog: i32 = 512,
    flags:   i32 = 0,
) -> i64 {
    let _ = tcp_init();
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_listen(host, port, backlog);
    }
    return net_internal::native_tcp_listen_dual(host, port, backlog, flags);
}

// Non-blockingly accepts a connection and extracts peer and local/original-dst endpoints.
// mode_flags: 0 = direct, 1 = tproxy, 2 = redirect (SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST).
// Returns fd (> 0), -1 EAGAIN, -3 EMFILE/ENFILE/ENOBUFS/ENOMEM, -4 ECONNABORTED/EPROTO/EINTR, -2 other.
fn tcp_accept_info(
    listener_fd:     i64,
    mode_flags:      i32,
    out_peer_ip:     u8[:],
    out_peer_ip_len: i32&,
    out_peer_port:   u16&,
    out_dst_ip:      u8[:],
    out_dst_ip_len:  i32&,
    out_dst_port:    u16&,
) -> i64 {
    guard listener_fd > 0 else { return -2; }
    return net_internal::native_tcp_accept_info(
        listener_fd,
        mode_flags,
        out_peer_ip,
        out_peer_ip_len,
        out_peer_port,
        out_dst_ip,
        out_dst_ip_len,
        out_dst_port,
    );
}

// Non-blocking binary accept without inet_ntop or redundant fcntl syscalls.
// `need_dst`: 0 = skip local/dst lookup, 1 = getsockname, 2 = SO_ORIGINAL_DST/IP6T_SO_ORIGINAL_DST.
// Returns fd (> 0), -1 EAGAIN, -3 EMFILE/ENFILE/ENOBUFS/ENOMEM, -4 ECONNABORTED/EPROTO/EINTR, -2 other.
fn tcp_accept_bin(
    listener_fd: i64,
    need_dst:    i32,
    out_peer:    BinEndpoint&,
    out_dst:     BinEndpoint&,
) -> i64 {
    out_peer = BinEndpoint { .. };
    out_dst = BinEndpoint { .. };
    guard listener_fd > 0 else { return -2; }
    return native_tcp_accept_bin(
        listener_fd,
        need_dst,
        out_peer.ip[..],
        out_peer.family,
        out_peer.port,
        out_dst.ip[..],
        out_dst.family,
        out_dst.port,
    );
}

// Non-blocking batched binary accept (up to 64 connections per call).
// Returns accepted count (>= 0) and writes stopping return code into `out_stop_rc`.
fn tcp_accept_batch_bin(
    listener_fd: i64,
    need_dst:    i32,
    out_fds:     i64[:],
    out_peers:   BinEndpoint[:],
    out_dsts:    BinEndpoint[:],
    out_stop_rc: i32&,
) -> i32 {
    out_stop_rc = 0;
    guard listener_fd > 0 && out_fds.len > 0 && out_peers.len > 0 else {
        out_stop_rc = -2;
        return 0;
    }
    var lim = min(min(out_fds.len, out_peers.len), 64);
    if need_dst != 0 {
        guard out_dsts.len > 0 else {
            out_stop_rc = -2;
            return 0;
        }
        lim = min(lim, out_dsts.len);
    }
    var p_ips:   u8[1024] = [0; 1024];
    var p_fams:  u8[64]   = [0; 64];
    var p_ports: u16[64]  = [0; 64];
    var d_ips:   u8[1024] = [0; 1024];
    var d_fams:  u8[64]   = [0; 64];
    var d_ports: u16[64]  = [0; 64];

    let n = native_tcp_accept_batch_bin(
        listener_fd,
        need_dst,
        out_fds[..lim],
        p_ips[..],
        p_fams[..lim],
        p_ports[..lim],
        d_ips[..],
        d_fams[..lim],
        d_ports[..lim],
        out_stop_rc,
    );
    guard n > 0 else { return 0; }
    let cnt = min(n as i64, lim);
    for i in cnt {
        let base = i * 16;
        guard i >= 0 && i < 64 && i < out_peers.len && base + 16 <= 1024 else { break; }
        out_peers[i].ip[..].copy_from(p_ips[base..base + 16]);
        out_peers[i].family = p_fams[i];
        out_peers[i].port = p_ports[i];
        if need_dst != 0 && i < out_dsts.len {
            out_dsts[i].ip[..].copy_from(d_ips[base..base + 16]);
            out_dsts[i].family = d_fams[i];
            out_dsts[i].port = d_ports[i];
        }
    }
    return cnt as i32;
}

// Reads local socket endpoint into binary IPv4/IPv6 form without `inet_ntop`.
fn tcp_getsockname_bin(sock_fd: i64, out_ep: BinEndpoint&) -> bool {
    out_ep = BinEndpoint { .. };
    guard sock_fd > 0 else { return false; }
    return native_tcp_getsockname_bin(sock_fd, out_ep.ip[..], out_ep.family, out_ep.port) == 0;
}

// Reads connected peer endpoint into binary IPv4/IPv6 form without `inet_ntop`.
fn tcp_getpeername_bin(sock_fd: i64, out_ep: BinEndpoint&) -> bool {
    out_ep = BinEndpoint { .. };
    guard sock_fd > 0 else { return false; }
    return native_tcp_getpeername_bin(sock_fd, out_ep.ip[..], out_ep.family, out_ep.port) == 0;
}

// Pre-connect TCP socket options applied BEFORE connect() so the initial outbound SYN
// carries the requested OS profile (TTL/hop-limit, MSS, RCVBUF, WINDOW_CLAMP, SO_MARK, source bind).
struct TcpConnectOptions {
    src_ip:              const u8[:] = "",
    dst_ip:              const u8[:] = "",
    dst_port:            u16         = 0,
    so_mark:             u32         = 0,
    ttl:                 i32         = 0,
    mss:                 i32         = 0,
    rcvbuf:              i32         = 0,
    window_clamp:        i32         = 0,
    notsent_lowat:       u32         = 0,
    local_port_lo:       u16         = 0,
    local_port_hi:       u16         = 0,
    tcp_nodelay:         bool        = true,
    keepalive_idle_sec:  i32         = 30,
    keepalive_intvl_sec: i32         = 5,
    keepalive_cnt:       i32         = 3,
    user_timeout_ms:     u32         = 15000,
    ip_family:           IpFamily    = IpFamily.Auto,
    local_bind_addr:     u8[..64]    = [],
}

// Binary-IP pre-connect TCP socket options avoiding `inet_pton` on hot connect paths.
struct TcpConnectBinOptions {
    src_ip:              u8[16] = [0; 16],
    dst_ip:              u8[16] = [0; 16],
    src_family:          u8     = 0,
    dst_family:          u8     = 4,
    dst_port:            u16    = 0,
    so_mark:             u32    = 0,
    ttl:                 i32    = 0,
    mss:                 i32    = 0,
    rcvbuf:              i32    = 0,
    window_clamp:        i32    = 0,
    notsent_lowat:       u32    = 0,
    local_port_lo:       u16    = 0,
    local_port_hi:       u16    = 0,
    tcp_nodelay:         bool   = true,
    keepalive_idle_sec:  i32    = 30,
    keepalive_intvl_sec: i32    = 5,
    keepalive_cnt:       i32    = 3,
    user_timeout_ms:     u32    = 15000,
}

// Begins a non-blocking IPv4/IPv6 TCP connect with pre-connect SYN profile options.
// Sets out_state (0 = connected, 1 = in progress, -1 = failed) and out_err
// (0 = ok, 1 = refused, 2 = unreach, 3 = timeout, 4 = EADDRNOTAVAIL, 5 = EMFILE/ENFILE/ENOBUFS/ENOMEM).
fn tcp_connect_with_options(
    opts:      const TcpConnectOptions&,
    out_state: i32&,
    out_err:   i32&,
) -> i64 {
    guard opts.dst_ip.len > 0 && opts.dst_port != 0 else {
        out_state = -1;
        out_err = -1;
        return -1;
    }
    let dst_is_v6 = opts.dst_ip.contains_byte(':');
    let family_mismatch = (opts.ip_family == IpFamily.Ipv4Only && dst_is_v6) ||
        (opts.ip_family == IpFamily.Ipv6Only && !dst_is_v6);
    guard !family_mismatch else {
        out_state = -1;
        out_err = 2;
        return -1;
    }
    let eff_src = if opts.local_bind_addr.len > 0 { opts.local_bind_addr[..] } else { opts.src_ip };
    let _ = tcp_init();
    return native_tcp_connect_opts_begin_ex(
        eff_src,
        opts.dst_ip,
        opts.dst_port,
        opts.so_mark,
        opts.ttl,
        opts.mss,
        opts.rcvbuf,
        opts.window_clamp,
        opts.notsent_lowat,
        opts.local_port_lo,
        opts.local_port_hi,
        if opts.tcp_nodelay { 1 } else { 0 },
        opts.keepalive_idle_sec,
        opts.keepalive_intvl_sec,
        opts.keepalive_cnt,
        opts.user_timeout_ms,
        out_state,
        out_err,
    );
}

// Begins a non-blocking TCP connect using raw 16-byte binary IPv4/IPv6 addresses without `inet_pton`.
fn tcp_connect_bin(
    opts:      const TcpConnectBinOptions&,
    out_state: i32&,
    out_err:   i32&,
) -> i64 {
    guard (opts.dst_family == 4 || opts.dst_family == 6) && opts.dst_port != 0 else {
        out_state = -1;
        out_err = 2;
        return -1;
    }
    let _ = tcp_init();
    return native_tcp_connect_bin(
        opts.src_ip[..],
        opts.src_family,
        opts.dst_ip[..],
        opts.dst_family,
        opts.dst_port,
        opts.so_mark,
        opts.ttl,
        opts.mss,
        opts.rcvbuf,
        opts.window_clamp,
        opts.notsent_lowat,
        opts.local_port_lo,
        opts.local_port_hi,
        if opts.tcp_nodelay { 1 } else { 0 },
        opts.keepalive_idle_sec,
        opts.keepalive_intvl_sec,
        opts.keepalive_cnt,
        opts.user_timeout_ms,
        out_state,
        out_err,
    );
}

// Begins a non-blocking IPv4/IPv6 TCP connect optionally bound to `src_ip` with `so_mark`.
// Sets out_state (0 = connected, 1 = in progress, -1 = failed) and out_err (mapped errno).
fn tcp_connect_bound_begin(
    src_ip:    const u8[:],
    dst_ip:    const u8[:],
    dst_port:  u16,
    so_mark:   u32,
    out_state: i32&,
    out_err:   i32&,
) -> i64 {
    guard dst_ip.len > 0 && dst_port != 0 else {
        out_state = -1;
        out_err = -1;
        return -1;
    }
    let _ = tcp_init();
    return net_internal::native_tcp_connect_opts_begin(
        src_ip, dst_ip, dst_port, so_mark, 0, 0, 0, 1, 30, 5, 3, 15000, out_state, out_err,
    );
}

// Reads async connect completion status via SO_ERROR (0 = ok, 1 = refused, 2 = unreach, 3 = timeout).
fn tcp_connect_status(sock_fd: i64) -> i32 {
    guard sock_fd > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return if net_internal::wasm_slot_valid(sock_fd) { 0 } else { -1 };
    }
    return net_internal::native_tcp_connect_status(sock_fd);
}

// Non-destructively peeks bytes from a socket using MSG_PEEK (-2 on WouldBlock).
fn tcp_recv_peek(sock_fd: i64, dst: u8[:]) -> i32 {
    guard sock_fd > 0 && dst.len > 0 else { return -1; }
    if net_internal::g_is_wasm_target {
        return net_internal::wasm_tcp_recv(sock_fd, dst, true);
    }
    return net_internal::native_tcp_recv_peek(sock_fd, dst);
}

// Configures IP_TTL (or IPV6_UNICAST_HOPS) on an outbound socket.
fn tcp_set_ttl(sock_fd: i64, ttl: i32, is_ipv6: bool = false) -> bool {
    guard sock_fd > 0 && ttl >= 1 && ttl <= 255 else { return false; }
    return net_internal::native_tcp_set_ttl(sock_fd, ttl, if is_ipv6 { 1 } else { 0 }) == 0;
}

// Configures TCP_MAXSEG (MSS clamp) on a socket before connect() on POSIX/Linux.
fn tcp_set_mss(sock_fd: i64, mss: i32) -> bool {
    guard sock_fd > 0 && mss >= 536 && mss <= 65495 else { return false; }
    return net_internal::native_tcp_set_mss(sock_fd, mss) == 0;
}

// Configures SO_RCVBUF (socket receive window buffer size) on a socket.
fn tcp_set_rcvbuf(sock_fd: i64, bytes: i32) -> bool {
    guard sock_fd > 0 && bytes > 0 else { return false; }
    return net_internal::native_tcp_set_rcvbuf(sock_fd, bytes) == 0;
}

// Creates a non-blocking kernel pipe pair for splice(2) forwarding (Linux only).
fn pipe_create(out_read_fd: i64&, out_write_fd: i64&) -> bool {
    return net_internal::native_pipe_create(out_read_fd, out_write_fd) == 0;
}

// Creates a non-blocking kernel pipe pair sized to `size_bytes` (clamped by pipe-max-size on Linux).
fn pipe_create_sized(
    out_read_fd:  i64&,
    out_write_fd: i64&,
    size_bytes:   i32 = 1048576,
) -> bool {
    out_read_fd = -1;
    out_write_fd = -1;
    guard size_bytes > 0 && !net_internal::g_is_wasm_target else { return false; }
    return native_pipe_create_sized(out_read_fd, out_write_fd, size_bytes) == 0;
}

// Closes a kernel pipe pair created by pipe_create.
fn pipe_close(read_fd: i64, write_fd: i64) {
    guard read_fd >= 0 || write_fd >= 0 else { return; }
    net_internal::native_pipe_close(read_fd, write_fd);
}

// Relays up to `max_bytes` from `src_fd` to `dst_fd` via a kernel pipe (Linux splice).
// Returns bytes transferred (> 0), 0 on EOF, -2 on WouldBlock, or -1 if unsupported/error.
fn tcp_splice_chunk(
    src_fd:        i64,
    dst_fd:        i64,
    pipe_r:        i64,
    pipe_w:        i64,
    max_bytes:     i64,
    in_pipe_bytes: i64&,
) -> i64 {
    guard src_fd > 0 && dst_fd > 0 && pipe_r >= 0 && pipe_w >= 0 && max_bytes > 0 else {
        return -1;
    }
    return net_internal::native_tcp_splice_chunk(src_fd, dst_fd, pipe_r, pipe_w, max_bytes, in_pipe_bytes);
}

// Splices up to `max_bytes` from `src_fd` to `dst_fd` through a shared worker pipe.
// Always leaves the shared pipe empty (`FIONREAD == 0`) by spilling any EAGAIN tail into `spill_dst`.
// Returns: 0 = Ok, 1 = Eof, 2 = WouldBlock, 3 = Spilled (`out_spilled` bytes in `spill_dst`), < 0 = Err.
fn tcp_splice_burst(
    src_fd:      i64,
    dst_fd:      i64,
    pipe_r:      i64,
    pipe_w:      i64,
    max_bytes:   i64,
    spill_dst:   u8[:],
    out_moved:   i64&,
    out_spilled: i64&,
) -> i32 {
    out_moved = 0;
    out_spilled = 0;
    guard src_fd > 0 && dst_fd > 0 && pipe_r >= 0 && pipe_w >= 0 && max_bytes > 0 else {
        return -1;
    }
    return native_tcp_splice_burst(
        src_fd, dst_fd, pipe_r, pipe_w, max_bytes, spill_dst, out_moved, out_spilled,
    );
}

// ---- AF_UNIX SOCK_SEQPACKET & SCM_RIGHTS FD Passing (Linux) ----------------

// Listens on an `AF_UNIX` `SOCK_SEQPACKET` path (`lstat`-checked unlink before bind, `O_NONBLOCK | O_CLOEXEC`).
fn unix_seq_listen(path: const u8[:], backlog: i32 = 16) -> i64 {
    guard path.len > 0 && path.len < 108 else { return -1; }
    let _ = tcp_init();
    if net_internal::g_is_wasm_target { return -1; }
    return native_unix_seq_listen(path, backlog);
}

// Non-blockingly accepts a `SOCK_SEQPACKET` peer and extracts its UID via `SO_PEERCRED`.
// Returns fd (> 0), -1 EAGAIN, -3 EMFILE/ENOBUFS/ENOMEM, -4 ECONNABORTED/EINTR, -2 other.
fn unix_seq_accept_nb(lfd: i64, out_peer_uid: u32&) -> i64 {
    out_peer_uid = 0xFFFFFFFF;
    guard lfd > 0 else { return -2; }
    if net_internal::g_is_wasm_target { return -2; }
    return native_unix_seq_accept_nb(lfd, out_peer_uid);
}

// Connects to an `AF_UNIX` `SOCK_SEQPACKET` listener (`SOCK_CLOEXEC`).
fn unix_seq_connect(path: const u8[:]) -> i64 {
    guard path.len > 0 && path.len < 108 else { return -1; }
    let _ = tcp_init();
    if net_internal::g_is_wasm_target { return -1; }
    return native_unix_seq_connect(path);
}

// Sends a metadata message and up to 253 file descriptors over `AF_UNIX` via `SCM_RIGHTS`.
// Returns metadata bytes sent (>= 0), -2 on WouldBlock, or -1 on error.
fn scm_send_fds(ufd: i64, meta: const u8[:], fds: const i32[:]) -> i32 {
    guard ufd > 0 && fds.len <= 253 else { return -1; }
    if net_internal::g_is_wasm_target { return -1; }
    return native_scm_send_fds(ufd, meta, fds);
}

// Receives a metadata message and `SCM_RIGHTS` descriptors (`MSG_CMSG_CLOEXEC`).
// Closes all received FDs and returns -1 on `MSG_CTRUNC`, `MSG_TRUNC`, or `out_fds` overflow.
fn scm_recv_fds(
    ufd:          i64,
    out_meta:     u8[:],
    out_fds:      i32[:],
    out_fd_count: i32&,
) -> i32 {
    out_fd_count = 0;
    guard ufd > 0 else { return -1; }
    if net_internal::g_is_wasm_target { return -1; }
    return native_scm_recv_fds(ufd, out_meta, out_fds, out_fd_count);
}

// Writes newline-separated local host IPv4/IPv6 addresses into `out_buf`.
fn net_get_local_ips(out_buf: u8[:]) -> i32 {
    guard out_buf.len > 0 else { return -1; }
    let _ = tcp_init();
    return net_internal::native_net_get_local_ips(out_buf);
}

// Opens a non-blocking UDP socket (`"::"` and unspecified IPv6 addresses use
// `IPV6_V6ONLY=0` dual-stack; explicit IPv6 uses `IPV6_V6ONLY=1`).
// `flags`: bit 1 (2) = force IPv6 on empty `bind_ip`, bit 2 (4) = `IP_FREEBIND` on Linux.
fn udp_open_dual(bind_ip: const u8[:] = "", bind_port: u16 = 0, flags: i32 = 0) -> i64 {
    let _ = tcp_init();
    return net_internal::native_udp_open_dual(bind_ip, bind_port, flags);
}

// Sends a non-blocking UDP datagram to an IPv4 or IPv6 literal (`-2` on WouldBlock).
// Automatically maps IPv4 destinations to `::ffff:a.b.c.d` when `sock_fd` is `AF_INET6`.
fn udp_sendto_dual(sock_fd: i64, data: const u8[:], dst_ip: const u8[:], dst_port: u16) -> i32 {
    guard sock_fd > 0 && dst_ip.len > 0 && dst_port != 0 else { return -1; }
    return net_internal::native_udp_sendto_dual(sock_fd, data, dst_ip, dst_port);
}

// Non-blockingly receives a UDP datagram and extracts sender IP + port (`-2` on WouldBlock).
fn udp_recvfrom_dual(
    sock_fd:         i64,
    out_buf:         u8[:],
    out_peer_ip:     u8[:],
    out_peer_ip_len: i32&,
    out_peer_port:   u16&,
) -> i32 {
    guard sock_fd > 0 && out_buf.len > 0 else { return -1; }
    return net_internal::native_udp_recvfrom_dual(sock_fd, out_buf, out_peer_ip, out_peer_ip_len, out_peer_port);
}

// Canonicalizes an IPv4 or IPv6 literal, collapsing IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
fn canonicalize_udp_peer_ip(raw: const u8[:]) -> url::IpAddr, bool {
    let addr, ok = url::parse_ip_addr(raw);
    guard ok else { return addr, false; }
    guard addr.family == url::IpFamily.V6 else { return addr, true; }
    var is_v4_mapped = addr.bytes[10] == 0xFF && addr.bytes[11] == 0xFF;
    for i in 10 {
        if addr.bytes[i] != 0 {
            is_v4_mapped = false;
        }
    }
    guard is_v4_mapped else { return addr, true; }
    var v4 = url::IpAddr { family: url::IpFamily.V4, .. };
    for i in 4 {
        v4.bytes[i] = addr.bytes[12 + i];
    }
    return v4, true;
}

// Executes a bounded-timeout synchronous UDP request/response to an IPv4 or IPv6 server.
fn udp_exchange_dual(
    server_ip:   const u8[:],
    server_port: u16,
    query:       const u8[:],
    out_resp:    u8[:],
    timeout_ms:  u32 = 1500,
) -> i32 {
    guard server_ip.len > 0 && server_ip.len < 128 && server_port != 0 && query.len > 0 && out_resp.len > 0 else {
        return -1;
    }
    let send_ip = if server_ip.len >= 2 && server_ip[0] == '[' && server_ip[server_ip.len - 1] == ']' {
        server_ip[1..^1]
    } else {
        server_ip
    };
    let expected_addr, ok_expected = canonicalize_udp_peer_ip(send_ip);
    guard ok_expected && tcp_init() else { return -1; }
    let flags: i32 = if goose_core::contains_byte(send_ip, ':') { 2 } else { 0 };
    let sock_fd = udp_open_dual("", 0, flags);
    guard sock_fd > 0 else { return -1; }
    defer tcp_close(sock_fd);

    let sent = udp_sendto_dual(sock_fd, query, send_ip, server_port);
    guard sent == query.len else { return -1; }

    let ep = epoll_create();
    guard ep >= 0 else { return -1; }
    defer epoll_close(ep);
    guard epoll_add(ep, sock_fd, EPOLL_READ, 1) else { return -1; }

    let deadline_ns = goose_core::add_sat_i64(clock_ns(), (timeout_ms as i64) * 1000000);
    var efds:      i64[4]  = [0; 4];
    var eud:       u64[4]  = [0; 4];
    var eev:       u32[4]  = [0; 4];
    var peer_ip:   u8[128] = [0; 128];
    var peer_len:  i32     = 0;
    var peer_port: u16     = 0;

    for attempt in 128 {
        let now_ns = clock_ns();
        if attempt > 0 && now_ns >= deadline_ns {
            return -2;
        }
        let rem_ns = max(0, deadline_ns - now_ns);
        let rem_ms = min(rem_ns / 1000000, 0x7FFFFFFF) as i32;
        let ready = net_internal::epoll_wait_events_direct(ep, efds[..], eud[..], eev[..], rem_ms);
        if ready == -4 { continue; }
        if ready < 0 { return -1; }
        if ready == 0 { return -2; }

        let got = udp_recvfrom_dual(sock_fd, out_resp, peer_ip[..], peer_len, peer_port);
        if got == -1 { return -1; }
        let plen: i64 = peer_len;
        if got <= 0 || peer_port != server_port || plen <= 0 || plen > peer_ip.len {
            continue;
        }
        let actual_addr, ok_actual = canonicalize_udp_peer_ip(peer_ip[..plen]);
        if ok_actual && url::ip_addr_equals(actual_addr, expected_addr) {
            return got;
        }
    }
    return -2;
}

// Returns filesystem disk usage percentage (0..100) for `path`, or -1 on error.
fn fs_disk_usage_percent(path: const u8[:]) -> i32 {
    guard path.len > 0 && path.len < 1024 else { return -1; }
    return net_internal::native_fs_disk_usage_percent(path);
}

// Returns last modification Unix timestamp in seconds for `path`, or -1 if missing.
fn fs_file_mtime(path: const u8[:]) -> i64 {
    guard path.len > 0 && path.len < 1024 else { return -1; }
    return net_internal::native_fs_file_mtime(path);
}
