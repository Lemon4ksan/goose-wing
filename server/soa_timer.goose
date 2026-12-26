// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Structure-of-Arrays (SoA) High-Density Connection Table & Fast Timeout Sweeper.
// Eliminates cache pollution during 1-second timeout sweeps by keeping hot fd,
// 1-byte timeout tick, stall deadline, and timer-link arrays separate from
// packed warm/cold connection metadata (`SoAConnMeta`) and peer state (`SoAConnPeer`).
// Lazily allocates parallel columns on demand with zero startup footprint.
// ============================================================================
// Structure-of-Arrays Connection & Timer Table (server/soa_timer.goose)
// ----------------------------------------------------------------------------
//   root struct SoAConnTable (hot fd/tick/wheel + packed meta/peers + sparse sni)
//     -> soa_table_alloc / soa_table_touch / soa_table_free
//     -> soa_table_sweep_expired (1-byte tick wheel sweep)
//
// Usage:
//   let slot = server::soa_table_alloc(table, fd, tick);
//   server::soa_table_touch(table, slot, next_tick);
//   let n = server::soa_table_sweep_expired(table, wheel, out_expired);
// ============================================================================
namespace wing_server;

import std;
import core;
import .internal;

namespace core = wing_core;
namespace server_internal = wing_server_internal;

const SOA_TABLE_CAP: i64 = 4096;

const SOA_INVALID_FD: i64 = -1;

const SOA_INVALID_TICK: u8 = 255;

// Intrusive doubly-linked list node for O(1) timing wheel bucket membership.
struct SoATimerLink {
    prev: i32 = -1,
    next: i32 = -1,
}

// Packed warm/cold per-slot connection state (consolidates 24 parallel columns into 1 data stack).
struct SoAConnMeta {
    half_close_deadline_ms: i64  = 0,
    phase_deadline_ms:      i64  = 0,
    leftover_off:           i64  = -1,
    tls_ct_off:             i64  = -1,
    generation:             u32  = 1,
    leftover_len:           u32  = 0,
    tls_ct_len:             u32  = 0,
    tx_off:                 i32  = -1,
    tx_cap:                 i32  = 0,
    tx_len:                 i32  = 0,
    conn_slot:              i32  = -1,
    ws_slot:                i32  = -1,
    h2_slot:                i32  = -1,
    tls_ep:                 i32  = -1,
    tls_hs:                 i32  = -1,
    tls_sni_idx:            i32  = -1,
    tls_slot:               u16  = 0xFFFF,
    tx_write_armed:         bool = false,
    close_after_tx:         bool = false,
    is_ws:                  bool = false,
    sent_100_continue:      bool = false,
    tls_alpn_is_h1:         bool = false,
    is_h2:                  bool = false,
    has_tls:                bool = false,
}

// Packed per-slot peer address and PROXY-protocol verification state (consolidates 7 columns).
struct SoAConnPeer {
    proxy_verified_conn: i64      = -1,
    proxy_verified_hash: u64      = 0,
    peer_ip_hash:        u64      = 0,
    proxy_verified_gen:  u32      = 0,
    proxy_verified:      bool     = false,
    has_peer_ip:         bool     = false,
    peer_ip:             u8[..46] = [],
}

// Structure-of-Arrays connection state table.
// Invariant(soa-column-lockstep): All 6 per-slot columns (fds, timeout_ticks,
// tx_stall_deadlines_ms, timer_links, meta, peers) grow and reset in exact lockstep via
// push_inactive_soa_slot and reset_soa_slot_fields (verified by soa_table_columns_aligned).
// Sparse sidecar tls_snis is indexed by meta[slot].tls_sni_idx, and free_l0/free_l1/
// wheel_heads/wheel_mask store allocator and wheel metadata.
root struct SoAConnTable {
    fds:                   i64[>..]          = [],
    timeout_ticks:         u8[>..]           = [],
    tx_stall_deadlines_ms: i64[>..]          = [],
    timer_links:           SoATimerLink[>..] = [],
    meta:                  SoAConnMeta[>..]  = [],
    peers:                 SoAConnPeer[>..]  = [],
    tls_snis:              u8[..255][>..]    = [],
    free_l0:               u64[>..]          = [],
    free_l1:               u64[>..]          = [],
    wheel_heads:           i32[240]          = [-1; 240],
    wheel_mask:            u64[4]            = [0; 4],
    count:                 i64               = 0,
    max_slots:             i64               = SOA_TABLE_CAP,
}

// Lazily attaches or clears a per-slot TLS SNI entry so plaintext HTTP/1.1 slots pay 4 bytes instead of 264 bytes.
fn soa_table_set_tls_sni(table: SoAConnTable&, slot: i64, sni: const u8[:]) -> bool {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 && slot < table.meta.len else {
        return false;
    }
    var sni_idx = table.meta[slot].tls_sni_idx as i64;
    if sni.len == 0 {
        if sni_idx >= 0 && sni_idx < table.tls_snis.len {
            table.tls_snis[sni_idx].clear();
        }
        return true;
    }
    guard sni.len <= 255 else { return false; }
    if sni_idx < 0 || sni_idx >= table.tls_snis.len {
        sni_idx = table.tls_snis.len;
        table.tls_snis.push([]);
        table.meta[slot].tls_sni_idx = sni_idx as i32;
    }
    guard sni_idx >= 0 && sni_idx < table.tls_snis.len else { return false; }
    return table.tls_snis[sni_idx].try_set(sni);
}

// Returns the lazily cached TLS SNI slice for an active SoA slot, or `""` when unset.
inline fn soa_table_get_tls_sni(table: const SoAConnTable&, slot: i64) -> const u8[:] {
    guard slot >= 0 && slot < table.meta.len else { return ""; }
    let sni_idx = table.meta[slot].tls_sni_idx as i64;
    guard sni_idx >= 0 && sni_idx < table.tls_snis.len else { return ""; }
    let sni .= table.tls_snis[sni_idx];
    let n = sni.len;
    guard n > 0 && n <= sni.len else { return ""; }
    return sni[0..n];
}

// Grows SoA columns lazily on demand so `slot` is addressable, raising `max_slots` when needed.
fn soa_table_ensure_slot(table: SoAConnTable&, slot: i64) -> bool {
    guard slot >= 0 && slot < 0x7FFFFFFF else { return false; }
    table.max_slots = max(table.max_slots, slot + 1);
    for _ in table.fds.len..(slot + 1) {
        server_internal::push_inactive_soa_slot(table);
    }
    return server_internal::soa_table_columns_aligned(table);
}

// Allocates an active connection slot in the SoA table, growing lazily up to `table.max_slots`.
fn soa_table_alloc(table: SoAConnTable&, fd: i64, timeout_tick: u8) -> i64 {
    guard fd > 0 else { return SOA_INVALID_FD; }
    let limit = min(table.fds.len, max(table.max_slots, 0));
    var idx = server_internal::soa_free_find_lowest(table, limit);
    if idx < 0 {
        guard table.fds.len < table.max_slots else { return SOA_INVALID_FD; }
        idx = table.fds.len;
        server_internal::push_inactive_soa_slot(table);
    }
    server_internal::reset_soa_slot_fields(table, idx, fd, timeout_tick);
    table.count = server_internal::advance_high_water_mark(table.count, idx);
    return idx;
}

// Releases a connection slot in the SoA table.
fn soa_table_free(table: SoAConnTable&, slot: i64) {
    guard server_internal::is_valid_slot(table, slot) else { return; }
    server_internal::reset_soa_slot_fields(table, slot, SOA_INVALID_FD, SOA_INVALID_TICK);
    server_internal::trim_soa_high_water_mark(table);
}

// Caches per-connection peer IP and its 64-bit FNV-1a hash in the SoA slot.
fn soa_table_set_peer_ip(table: SoAConnTable&, slot: i64, ip: const u8[:]) {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 && slot < table.peers.len else {
        return;
    }
    let resolved_ip = if ip.len > 0 { ip } else { "0.0.0.0" };
    let peer .= table.peers[slot];
    let _ = peer.peer_ip.try_set(resolved_ip);
    peer.peer_ip_hash = core::fnv1a_64(resolved_ip);
    peer.has_peer_ip = true;
}

// Returns cached peer IP slice for an active SoA slot, or empty slice if unpopulated.
fn soa_table_get_peer_ip(table: const SoAConnTable&, slot: i64) -> const u8[:] {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 else { return ""; }
    let peers = table.peers[..];
    guard slot >= 0 && slot < peers.len && peers[slot].has_peer_ip else { return ""; }
    let ip = &peers[slot].peer_ip;
    return ip[..];
}

// Updates the timeout tick for an active connection slot (activity refresh).
inline fn soa_table_touch(table: SoAConnTable&, slot: i64, new_tick: u8) {
    if slot == 0 && table.fds.len == 0 && table.max_slots > 0 {
        server_internal::push_inactive_soa_slot(table);
    }
    guard server_internal::is_active_slot(table, slot) else { return; }
    server_internal::soa_wheel_relink(table, slot, new_tick);
}

// Sweeps active connection deadlines in O(1 + k) via the 240-bucket hashed timing wheel.
// Returns count of expired connection slots written into `out_expired`.
fn soa_table_sweep_expired(
    table:       SoAConnTable&,
    timer_wheel: const core::TickTimerWheel&,
    out_expired: i64[:],
) -> i64 {
    guard timer_wheel.last_elapsed > 0 && out_expired.len > 0 else { return 0; }
    let expired_mask = server_internal::build_elapsed_wheel_mask(timer_wheel);
    let max_out = out_expired.len;
    var expired_n: i64 = 0;

    for w in 4 {
        var active = table.wheel_mask[w] & expired_mask[w];
        while active != 0 && expired_n < max_out {
            let bit = ctz(active);
            active &= active - 1;
            let bucket = (w << 6) | bit;
            expired_n = server_internal::collect_wheel_bucket_expired(table, bucket, out_expired, expired_n);
        }
    }
    return expired_n;
}
