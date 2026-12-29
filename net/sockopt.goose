// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 OS Socket Parameter Tuning & p0f SYN Real Wire Alignment.
// Configures kernel socket options (TTL, Window Size, Don't Fragment, TCP_NODELAY)
// matching target browser OS profiles for passive network inspection evasion (p0f v3).
// ============================================================================
// OS Socket Options & p0f Profiles (net/sockopt.goose)
// ----------------------------------------------------------------------------
//   SocketP0fKind -> p0f_socket_config / validate_p0f_socket_invariants
//   SocketOptions -> apply_socket_options (keepalive, buffers, tuning)
//
// Usage:
//   let prof = net_internal::p0f_socket_config(net_internal::SocketP0fKind.Linux);
//   let ok = net_internal::validate_p0f_socket_invariants(prof);
// ============================================================================
namespace wing_net_internal;

import std;
import core;
import .internal;

extern fn native_tcp_set_ipv6_only(sock_fd: i64, enable: i32) -> i32 = "wing_tcp_set_ipv6_only";
extern fn native_tcp_set_skip_iocp_on_success(sock_fd: i64, enable: i32) -> i32 = "wing_tcp_set_skip_iocp_on_success";

// ---- OS-Level Socket Constants ------------------------------------------

// Protocol Levels
const IPPROTO_IP:  i32 = 0;
const IPPROTO_TCP: i32 = 6;

// Socket Level Constants
const SOL_SOCKET_WIN:   i32 = 0xFFFF;
const SOL_SOCKET_POSIX: i32 = 1;

// Socket Option Names (Universal / Windows / Linux)
const SO_RCVBUF_OPT:    i32 = 0x1002; // Windows SO_RCVBUF (or 8 on Linux)
const SO_SNDBUF_OPT:    i32 = 0x1001; // Windows SO_SNDBUF (or 7 on Linux)
const SO_KEEPALIVE_OPT: i32 = 0x0008; // SO_KEEPALIVE
const TCP_NODELAY_OPT:  i32 = 0x0001; // TCP_NODELAY
const SO_LINGER_OPT:    i32 = 0x0080; // SO_LINGER
const SO_REUSEADDR_OPT: i32 = 0x0004; // SO_REUSEADDR
const SO_REUSEPORT_OPT: i32 = 0x0200; // SO_REUSEPORT

// Channel shutdown modes
const SHUT_RD:   i32 = 0;
const SHUT_WR:   i32 = 1;
const SHUT_RDWR: i32 = 2;

// IP Level Option Names
const IP_TTL_OPT:            i32 = 4;  // IP_TTL
const IP_DONTFRAG_WIN:       i32 = 14; // Windows IP_DONTFRAGMENT
const IP_MTU_DISCOVER_LINUX: i32 = 10; // Linux IP_MTU_DISCOVER (PMTUDISC_DO = 2)

// ---- Socket p0f Profile Configuration -----------------------------------

// Layer-4 socket persona selector passed to p0f_socket_config to build a
// SocketP0fProfile (TTL, window size, DF, TCP_NODELAY, MSS, wscale).
// Package-local enum; it does not encode OS kernel or p0f v3 numeric IDs.
// Note: only None and Custom have dedicated branches in p0f_socket_config;
// Wing (and any unmatched value) sets os_name to "Wing/1.0 NetStack" with the
// struct defaults (TTL 64, window 65535, DF true, nodelay true, wscale 8).
enum SocketP0fKind {
    // Disables DF and TCP_NODELAY, sets wscale to 7, and labels os_name
    // "Raw/None NetStack".
    None,
    // Default Wing persona keeping SocketP0fProfile defaults and labeling
    // os_name "Wing/1.0 NetStack".
    Wing,
    // Placeholder custom persona keeping SocketP0fProfile defaults and
    // labeling os_name "Custom NetStack" for caller overrides.
    Custom,
}

struct SocketP0fProfile {
    ttl:               i32      = 64,
    window_size:       i32      = 65535,
    has_dont_fragment: bool     = true,
    tcp_nodelay:       bool     = true,
    tcp_keepalive:     bool     = true,
    mss:               i32      = 1460,
    wscale:            i32      = 8,
    os_name:           u8[..32] = "Universal/POSIX",
}

// Generates the socket option profile from a Layer-4 socket persona enum.
fn p0f_socket_config(p: SocketP0fKind) -> SocketP0fProfile {
    var cfg = SocketP0fProfile { .. };
    if p == SocketP0fKind.None {
        cfg.has_dont_fragment = false;
        cfg.tcp_nodelay = false;
        cfg.wscale = 7;
        let _ = cfg.os_name.try_set("Raw/None NetStack");
    } else if p == SocketP0fKind.Custom {
        let _ = cfg.os_name.try_set("Custom NetStack");
    } else {
        let _ = cfg.os_name.try_set("Wing/1.0 NetStack");
    }
    return cfg;
}

// Validates whether the socket profile parameters comply with p0f v3 invariants
fn validate_p0f_socket_invariants(cfg: const SocketP0fProfile&) -> bool {
    // TTL must be a standard IP TTL (32, 64, 128, 255)
    guard cfg.ttl == 32 || cfg.ttl == 64 || cfg.ttl == 128 || cfg.ttl == 255 else {
        return false;
    }
    // Window size must be within 16-bit TCP header window (or scaled up to 65535)
    guard cfg.window_size > 0 && cfg.window_size <= 65535 else {
        return false;
    }
    // MSS must be realistic (standard ethernet 1460 or jumboframes)
    guard cfg.mss >= 536 && cfg.mss <= 8960 else {
        return false;
    }
    // WScale must be 0..14
    guard cfg.wscale >= 0 && cfg.wscale <= 14 else {
        return false;
    }
    return true;
}

// Formats a human-readable summary of the socket configuration
fn format_socket_p0f_summary<B>(cfg: const SocketP0fProfile&, out: B&) {
    out.append("OS: ");
    out.append(cfg.os_name[..]);
    out.append(" | TTL=");
    cfg.ttl.format_i64_dec(out);
    out.append(" | Window=");
    cfg.window_size.format_i64_dec(out);
    out.append(" | DF=");
    out.append(if cfg.has_dont_fragment { "1" } else { "0" });
    out.append(" | WScale=");
    cfg.wscale.format_i64_dec(out);
    out.append(" | TCP_NODELAY=");
    out.append(if cfg.tcp_nodelay { "1" } else { "0" });
}

// Cross-platform Layer 4 socket option configuration (TCP keepalive, dual-stack IPv6, and Windows IOCP bypass).
struct SocketOptions {
    reuse_addr:               bool = true,
    reuse_port:               bool = false,
    tcp_nodelay:              bool = true,
    recv_buf_size:            i32  = 0,
    send_buf_size:            i32  = 0,
    tcp_quickack:             bool = false,
    tcp_cork:                 bool = false,
    tcp_fastopen:             i32  = 0,
    keepalive_idle_secs:      i32  = 0,
    keepalive_interval_secs:  i32  = 0,
    keepalive_probes:         i32  = 0,
    ipv6_only:                bool = false,
    win_skip_iocp_on_success: bool = true,
}

inline fn is_valid_socket_options(opts: const SocketOptions&) -> bool {
    return opts.recv_buf_size >= 0 && opts.send_buf_size >= 0 && opts.tcp_fastopen >= 0 &&
           opts.keepalive_idle_secs >= 0 && opts.keepalive_interval_secs >= 0 && opts.keepalive_probes >= 0;
}

inline fn apply_tcp_keepalive_option(fd: i64, opts: const SocketOptions&) -> bool {
    guard opts.keepalive_idle_secs > 0 else { return true; }
    let intvl = max(opts.keepalive_interval_secs, 1);
    let cnt = max(opts.keepalive_probes, 1);
    return native_tcp_set_keepalive_params(fd, opts.keepalive_idle_secs, intvl, cnt) == 0;
}

inline fn apply_tcp_buf_and_tuning_options(fd: i64, opts: const SocketOptions&) -> bool {
    guard opts.recv_buf_size <= 0 || native_tcp_set_rcvbuf(fd, opts.recv_buf_size) == 0 else { return false; }
    guard opts.send_buf_size <= 0 || native_tcp_set_sndbuf(fd, opts.send_buf_size) == 0 else { return false; }
    guard !opts.tcp_quickack || native_tcp_set_quickack(fd, 1) == 0 else { return false; }
    guard !opts.tcp_cork || native_tcp_set_cork(fd, 1) == 0 else { return false; }
    guard opts.tcp_fastopen <= 0 || native_tcp_set_fastopen(fd, opts.tcp_fastopen) == 0 else { return false; }
    return true;
}

// Validates and applies `SocketOptions` to a live socket descriptor `fd` (> 0).
// Returns false if `fd <= 0`, `opts` is invalid, or any requested `setsockopt` fails.
fn apply_socket_options(fd: i64, opts: const SocketOptions&) -> bool {
    guard fd > 0 && is_valid_socket_options(opts) else { return false; }
    let reuse_flag:   i32 = if opts.reuse_addr { 1 } else { 0 };
    let nodelay_flag: i32 = if opts.tcp_nodelay { 1 } else { 0 };
    guard native_tcp_set_reuseaddr(fd, reuse_flag) == 0 else { return false; }
    guard !opts.reuse_port || native_tcp_set_reuseport(fd, 1) == 0 else { return false; }
    guard native_tcp_set_nodelay(fd, nodelay_flag) == 0 else { return false; }
    guard !opts.ipv6_only || native_tcp_set_ipv6_only(fd, 1) == 0 else { return false; }
    guard !opts.win_skip_iocp_on_success || native_tcp_set_skip_iocp_on_success(fd, 1) == 0 else { return false; }
    guard apply_tcp_buf_and_tuning_options(fd, opts) else { return false; }
    return apply_tcp_keepalive_option(fd, opts);
}
