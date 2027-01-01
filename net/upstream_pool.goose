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
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .pool;
import .tcp;
import .transport;
import .internal;
import .pool_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

const EPOLLRDHUP: u32 = 0x2000;

// Maximum warm upstream connections in `UpstreamPool`.
const UPSTREAM_POOL_CAPACITY: i32 = 64;
const UPSTREAM_SLOT_NONE:     u8  = 0xFF;

// Concurrency mode for UpstreamPool operations (register, notify, acquire,
// release). Default on UpstreamPool.lock_mode is WorkerLocal (zero lock
// overhead). Callers sharing one UpstreamPool across OS threads must set
// SharedLocked to serialize access through native_net_pool_lock/unlock.
enum UpstreamPoolLockMode {
    // Pool is owned by a single reactor worker thread; no mutex calls run.
    WorkerLocal,
    // Pool may be accessed from multiple threads; each public operation
    // acquires native_net_pool_lock for its duration.
    SharedLocked,
}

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

// Zero-allocation hash-indexed upstream pool holding up to 64 warm origin connections.
// Lock-free per worker by default (`WorkerLocal`); opt into `SharedLocked` if shared across threads.
struct UpstreamPool {
    entries:       UpstreamConnEntry[..64] = [],
    evicted_rdhup: u64                     = 0,
    lock_mode:     UpstreamPoolLockMode    = UpstreamPoolLockMode.WorkerLocal,
    part_head:     u8[128]                 = [0xFF; 128],
    part_next:     u8[64]                  = [0xFF; 64],
    part_bucket:   u8[64]                  = [0xFF; 64],
    part_hash:     u64[64]                 = [0; 64],
    fd_head:       u8[128]                 = [0xFF; 128],
    fd_next:       u8[64]                  = [0xFF; 64],
    fd_bucket:     u8[64]                  = [0xFF; 64],
    active_mask:   u64                     = 0,
}

abortfree inline fn upstream_fd_bucket(fd: i64) -> i64 {
    let h = (fd as! u64) * 11400714819323198485;
    return ((h >> 57) & 127) as i64;
}

abortfree inline fn upstream_partition_hash(
    endpoint:        const OriginEndpoint&,
    tls_fingerprint: u64,
    nik:             u64,
) -> u64 {
    let host = endpoint.host[..];
    let n = host.len;
    var h = 0x9e3779b97f4a7c15 ^ ((endpoint.port as u64) << 48) ^ (n as! u64);
    h = (h ^ tls_fingerprint) * 0xbf58476d1ce4e5b9;
    h = (h ^ nik) * 0x94d049bb133111eb;
    var i: i64 = 0;
    while i >= 0 && i + 8 <= n {
        let w = goose_core::swar_to_lower_64(goose_core::read_le_u64(host, i));
        h = (h ^ w) * 0x9e3779b97f4a7c15;
        i += 8;
    }
    guard i >= 0 && i <= n else { return h; }
    for b in host[i..] {
        let lo: u64 = if b >= 'A' && b <= 'Z' { b | 0x20 } else { b };
        h = (h ^ lo) * 0x100000001b3;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccd;
    h ^= h >> 33;
    return h;
}

abortfree inline fn upstream_unlink_chain(
    heads:   u8[128]&,
    nexts:   u8[64]&,
    buckets: u8[64]&,
    slot:    u8,
) {
    let s = (slot & 63) as i64;
    let b = buckets[s];
    guard b != UPSTREAM_SLOT_NONE else { return; }
    let bi = (b & 127) as i64;
    let after = nexts[s];
    if heads[bi] == slot {
        heads[bi] = after;
    } else {
        var cur = heads[bi];
        for _ in 64 {
            guard cur != UPSTREAM_SLOT_NONE else { break; }
            let ci = (cur & 63) as i64;
            if nexts[ci] == slot {
                nexts[ci] = after;
                break;
            }
            cur = nexts[ci];
        }
    }
    nexts[s] = UPSTREAM_SLOT_NONE;
    buckets[s] = UPSTREAM_SLOT_NONE;
}

abortfree inline fn upstream_link_slot(pool: UpstreamPool&, slot: u8, ph: u64, fd: i64) {
    let s = (slot & 63) as i64;
    let pbi = (ph & 127) as i64;
    pool.part_hash[s] = ph;
    pool.part_bucket[s] = pbi as u8;
    pool.part_next[s] = pool.part_head[pbi];
    pool.part_head[pbi] = slot;

    let fbi = upstream_fd_bucket(fd) & 127;
    pool.fd_bucket[s] = fbi as u8;
    pool.fd_next[s] = pool.fd_head[fbi];
    pool.fd_head[fbi] = slot;
    pool.active_mask |= (1 as u64) << (slot & 63);
}

inline fn upstream_unlink_slot(pool: UpstreamPool&, slot: u8) {
    upstream_unlink_chain(pool.part_head, pool.part_next, pool.part_bucket, slot);
    upstream_unlink_chain(pool.fd_head, pool.fd_next, pool.fd_bucket, slot);
    pool.active_mask &= ~((1 as u64) << (slot & 63));
}

inline fn upstream_evict_slot(pool: UpstreamPool&, idx: i64) {
    guard idx >= 0 && idx < pool.entries.len else { return; }
    net_internal::evict_upstream_rdhup(pool, pool.entries[idx]);
    upstream_unlink_slot(pool, idx as u8);
}

inline fn upstream_has_active_fd(pool: const UpstreamPool&, fd: i64) -> bool {
    var cur = pool.fd_head[upstream_fd_bucket(fd) & 127];
    for _ in 64 {
        guard cur != UPSTREAM_SLOT_NONE else { break; }
        let idx = (cur & 63) as i64;
        guard idx < pool.entries.len else { break; }
        let e .= pool.entries[idx];
        if (e.healthy || e.in_use) && e.fd == fd {
            return true;
        }
        cur = pool.fd_next[idx];
    }
    return false;
}

inline fn upstream_find_reusable_slot(pool: const UpstreamPool&) -> i64 {
    let n = pool.entries.len;
    guard n > 0 else { return -1; }
    let len_mask: u64 = if n >= 64 { 0xFFFFFFFFFFFFFFFF } else { ((1 as u64) << (n as u32)) - 1 };
    let free_bits = (~pool.active_mask) & len_mask;
    if free_bits != 0 {
        return ctz(free_bits);
    }
    guard n >= 64 else { return -1; }
    for i in n {
        guard i >= 0 && i < pool.entries.len else { break; }
        if !pool.entries[i].healthy && !pool.entries[i].in_use {
            return i;
        }
    }
    return -1;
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
    let locked = pool.lock_mode == UpstreamPoolLockMode.SharedLocked;
    if locked { net_internal::native_net_pool_lock(); }
    defer if locked { net_internal::native_net_pool_unlock(); };
    guard fd > 0 && !endpoint.overflowed && !upstream_has_active_fd(pool, fd) else { return false; }

    let ph = upstream_partition_hash(endpoint, tls_fingerprint, nik);
    let entry = UpstreamConnEntry {
        fd:              fd,
        endpoint:        copy(endpoint),
        tls_fingerprint: tls_fingerprint,
        nik:             nik,
        epoll_events:    0,
        in_use:          false,
        healthy:         true,
    };
    let reuse_idx = upstream_find_reusable_slot(pool);
    if reuse_idx >= 0 && reuse_idx < pool.entries.len {
        upstream_unlink_slot(pool, reuse_idx as u8);
        guard reuse_idx >= 0 && reuse_idx < pool.entries.len else { return false; }
        let slot .= pool.entries[reuse_idx];
        net_internal::close_upstream_entry_fd(slot);
        slot = entry;
        upstream_link_slot(pool, reuse_idx as u8, ph, fd);
        return true;
    }
    let new_idx = pool.entries.len;
    guard pool.entries.try_push(entry) else {
        return false;
    }
    upstream_link_slot(pool, new_idx as u8, ph, fd);
    return true;
}

// Signals epoll event flags (including EPOLLRDHUP, EPOLL_ERR, EPOLL_HUP) on an upstream socket descriptor.
// Immediately marks idle connections with disconnect/error flags as unhealthy and evicts them.
// Defense(upstream-rdhup-loss): Accumulates epoll flags via bitwise OR while in_use and merges on
// release; overwriting or skipping in_use sockets loses EPOLLRDHUP and re-pools dead fds.
fn notify_upstream_epoll_events(pool: UpstreamPool&, fd: i64, events: u32) -> bool {
    let locked = pool.lock_mode == UpstreamPoolLockMode.SharedLocked;
    if locked { net_internal::native_net_pool_lock(); }
    defer if locked { net_internal::native_net_pool_unlock(); };
    var matched = false;
    var cur = pool.fd_head[upstream_fd_bucket(fd) & 127];
    for _ in 64 {
        guard cur != UPSTREAM_SLOT_NONE else { break; }
        let idx = (cur & 63) as i64;
        guard idx < pool.entries.len else { break; }
        let next_slot = pool.fd_next[idx];
        let e .= pool.entries[idx];
        if e.fd == fd && e.healthy {
            e.epoll_events |= events;
            matched = true;
            if net_internal::is_epoll_rdhup_signaled(e.epoll_events) && !e.in_use {
                upstream_evict_slot(pool, idx);
            }
        }
        cur = next_slot;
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
    let locked = pool.lock_mode == UpstreamPoolLockMode.SharedLocked;
    if locked { net_internal::native_net_pool_lock(); }
    defer if locked { net_internal::native_net_pool_unlock(); };
    guard !endpoint.overflowed else { return -1, false; }
    let ph = upstream_partition_hash(endpoint, tls_fingerprint, nik);
    var cur = pool.part_head[(ph & 127) as i64];
    for _ in 64 {
        guard cur != UPSTREAM_SLOT_NONE else { break; }
        let idx = (cur & 63) as i64;
        guard idx < pool.entries.len else { break; }
        let next_slot = pool.part_next[idx];
        let e .= pool.entries[idx];
        if e.healthy && !e.in_use {
            if e.epoll_events != 0 && net_internal::is_epoll_rdhup_signaled(e.epoll_events) {
                upstream_evict_slot(pool, idx);
            } else if pool.part_hash[idx] == ph &&
                net_internal::matches_upstream_partition(e, endpoint, tls_fingerprint, nik) {
                e.in_use = true;
                return e.fd, true;
            }
        } else if !e.healthy && !e.in_use {
            upstream_unlink_slot(pool, cur);
        }
        cur = next_slot;
    }
    return -1, false;
}

// Releases an acquired upstream connection back to the idle pool if healthy.
fn release_upstream_conn(pool: UpstreamPool&, fd: i64, events: u32 = 0) -> bool {
    let locked = pool.lock_mode == UpstreamPoolLockMode.SharedLocked;
    if locked { net_internal::native_net_pool_lock(); }
    defer if locked { net_internal::native_net_pool_unlock(); };
    var cur = pool.fd_head[upstream_fd_bucket(fd) & 127];
    for _ in 64 {
        guard cur != UPSTREAM_SLOT_NONE else { break; }
        let idx = (cur & 63) as i64;
        guard idx < pool.entries.len else { break; }
        let next_slot = pool.fd_next[idx];
        let e .= pool.entries[idx];
        if e.fd == fd && e.in_use {
            e.in_use = false;
            let effective_events = events | e.epoll_events;
            e.epoll_events = effective_events;
            if effective_events != 0 && net_internal::is_epoll_rdhup_signaled(effective_events) {
                upstream_evict_slot(pool, idx);
                return false;
            }
            return e.healthy;
        }
        cur = next_slot;
    }
    return false;
}
