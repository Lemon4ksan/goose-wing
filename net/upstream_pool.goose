// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server-side warm upstream connection pool with EPOLLRDHUP eviction.
// ============================================================================
// Server-Side Upstream Pool (net/upstream_pool.goose)
// ----------------------------------------------------------------------------
//   (OriginEndpoint, tls_fingerprint, nik) -> UpstreamConnEntry[..64]
//     -> register / acquire / release + EPOLLRDHUP health eviction
//
// Usage:
//   let fd, hit = net::acquire_upstream_conn(pool, endpoint, tls_fp, nik);
//   let _ = net::release_upstream_conn(pool, fd, events);
// ============================================================================
namespace wing_net;

import std;
import core;
import .pool;
import .tcp;
import .transport;
import .internal;
import .pool_internal;

namespace net_internal = wing_net_internal;

const EPOLLRDHUP: u32 = 0x2000;

// Maximum warm upstream connections in `UpstreamPool`.
const UPSTREAM_POOL_CAPACITY: i32 = 64;

// Warm upstream origin connection entry isolated by (endpoint, tls_fingerprint, nik: u64).
struct UpstreamConnEntry {
    fd:              i64            = -1,
    endpoint:        OriginEndpoint = OriginEndpoint { .. },
    tls_fingerprint: u64            = 0,
    nik:             u64            = 0,
    epoll_events:    u32            = 0,
    in_use:          bool           = false,
    healthy:         bool           = true,
}

// Zero-allocation upstream pool indexing up to 64 warm origin connections.
struct UpstreamPool {
    entries:       UpstreamConnEntry[..64] = [],
    evicted_rdhup: u64                     = 0,
}

// Registers a warm upstream connection into `UpstreamPool`, reusing evicted slots or appending up to 64.
// Fails closed with `false` if all 64 slots are active (Invariant 13).
fn register_upstream_conn(
    pool:            UpstreamPool&,
    fd:              i64,
    endpoint:        const OriginEndpoint&,
    tls_fingerprint: u64,
    nik:             u64,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    guard fd > 0 && !endpoint.overflowed else { return false; }
    for &existing in pool.entries {
        guard !((existing.healthy || existing.in_use) && existing.fd == fd) else { return false; }
    }
    let entry = UpstreamConnEntry {
        fd:              fd,
        endpoint:        copy(endpoint),
        tls_fingerprint: tls_fingerprint,
        nik:             nik,
        epoll_events:    0,
        in_use:          false,
        healthy:         true,
    };
    for i in pool.entries.len {
        guard i >= 0 && i < pool.entries.len else { break; }
        let cur .= pool.entries[i];
        if !cur.healthy && !cur.in_use {
            net_internal::close_upstream_entry_fd(cur);
            cur = entry;
            return true;
        }
    }
    guard pool.entries.try_push(entry) else {
        return false;
    }
    return true;
}

// Signals epoll event flags (including EPOLLRDHUP, EPOLL_ERR, EPOLL_HUP) on an upstream socket descriptor.
// Immediately marks idle connections with disconnect/error flags as unhealthy and evicts them.
// Defense(upstream-rdhup-loss): Accumulates epoll flags via bitwise OR while in_use and merges on
// release; overwriting or skipping in_use sockets loses EPOLLRDHUP and re-pools dead fds.
fn notify_upstream_epoll_events(pool: UpstreamPool&, fd: i64, events: u32) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    var matched = false;
    for i in pool.entries.len {
        guard i >= 0 && i < pool.entries.len else { break; }
        let cur .= pool.entries[i];
        guard cur.fd == fd && cur.healthy else { continue; }
        cur.epoll_events |= events;
        matched = true;
        if net_internal::is_epoll_rdhup_signaled(cur.epoll_events) && !cur.in_use {
            net_internal::evict_upstream_rdhup(pool, cur);
        }
    }
    return matched;
}

// Acquires a warm idle upstream connection matching `(endpoint, tls_fingerprint, nik)`.
// Evicts and skips any connection that has signaled `EPOLLRDHUP`, `EPOLL_ERR`, or `EPOLL_HUP` while idle.
fn acquire_upstream_conn(
    pool:            UpstreamPool&,
    endpoint:        const OriginEndpoint&,
    tls_fingerprint: u64,
    nik:             u64,
) -> i64, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    guard !endpoint.overflowed else { return -1, false; }
    for i in pool.entries.len {
        guard i >= 0 && i < pool.entries.len else { break; }
        let cur .= pool.entries[i];
        guard cur.healthy && !cur.in_use else { continue; }
        if net_internal::is_epoll_rdhup_signaled(cur.epoll_events) {
            net_internal::evict_upstream_rdhup(pool, cur);
            continue;
        }
        if net_internal::matches_upstream_partition(cur, endpoint, tls_fingerprint, nik) {
            cur.in_use = true;
            return cur.fd, true;
        }
    }
    return -1, false;
}

// Releases an acquired upstream connection back to the idle pool if healthy.
fn release_upstream_conn(pool: UpstreamPool&, fd: i64, events: u32 = 0) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for i in pool.entries.len {
        guard i >= 0 && i < pool.entries.len else { break; }
        let cur .= pool.entries[i];
        guard cur.fd == fd && cur.in_use else { continue; }
        cur.in_use = false;
        let effective_events = events | cur.epoll_events;
        cur.epoll_events = effective_events;
        if net_internal::is_epoll_rdhup_signaled(effective_events) {
            net_internal::evict_upstream_rdhup(pool, cur);
            return false;
        }
        return cur.healthy;
    }
    return false;
}
