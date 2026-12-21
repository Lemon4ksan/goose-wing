// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// server/cache.goose
// Coalescing High-Throughput HTTP Route Cache (uWebSockets HttpCache.h).
// Protects endpoints from thundering herds by caching rendered HTTP wire responses.
// Uses dual-expiry windows (lower_expiry_ms, upper_expiry_ms):
// - lower_expiry_ms: Freshness window; requests served instantly from cache.
// - upper_expiry_ms: Maximum staleness; served during background refresh to prevent herd spikes.
namespace wing_server;

import std;
import core;
import .internal;

namespace server_internal = wing_server_internal;

enum CacheLookup {
    HitFresh,
    HitStaleNeedsUpdate,
    Miss,
}

struct CacheEntry {
    created_ms:   u64         = 0,
    handler_id:   i32         = -1,
    content_type: u8[..64]    = [],
    etag:         u8[..64]    = [],
    url_key:      u8[..256]   = [],
    wire:         u8[..16384] = [],
    is_valid:     bool        = false,
    prev_lru:     i32         = -1,
    next_lru:     i32         = -1,
}

struct HttpRouteCache {
    created_ms:      u64         = 0,
    lower_expiry_ms: u64         = 1000,
    upper_expiry_ms: u64         = 5000,
    handler_id:      i32         = -1,
    content_type:    u8[..64]    = [],
    etag:            u8[..64]    = [],
    url_key:         u8[..256]   = [],
    wire:            u8[..16384] = [],
    is_valid:        bool        = false,
    is_updating:     bool        = false,
    entry_slots:     i32[..8]    = [],
    lru_head:        i32         = -1,
    lru_tail:        i32         = -1,
}

var g_route_cache_entries: CacheEntry[>..] = [];

inline fn route_cache_entry_gidx(c: const HttpRouteCache&, idx: i64) -> i64 {
    guard idx >= 0 && idx < c.entry_slots.len else { return -1; }
    let g_idx = c.entry_slots[idx] as i64;
    guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { return -1; }
    return g_idx;
}

fn new_http_route_cache(lower_expiry_ms: u64 = 1000, upper_expiry_ms: u64 = 5000) -> HttpRouteCache {
    return HttpRouteCache { lower_expiry_ms: lower_expiry_ms, upper_expiry_ms: upper_expiry_ms, .. };
}

// Looks up cached wire response at time now_ms and promotes hit entry in O(1) LRU order.
fn cache_lookup(
    c:          HttpRouteCache&,
    now_ms:     u64,
    handler_id: i32         = -1,
    url_key:    const u8[:] = "",
) -> CacheLookup {
    guard url_key.len <= c.url_key.cap else {
        return CacheLookup.Miss;
    }
    for i in c.entry_slots.len {
        let g_idx = route_cache_entry_gidx(c, i);
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { continue; }
        let hit .= g_route_cache_entries[g_idx];
        if server_internal::route_entry_matches(hit, handler_id, url_key) {
            server_internal::touch_cache_lru(c, i as i32);
            server_internal::sync_active_cache_entry(c, hit);
            return server_internal::classify_cache_age(c, hit.created_ms, now_ms);
        }
    }
    guard c.entry_slots.len == 0 && c.is_valid && c.wire.len > 0 else {
        return CacheLookup.Miss;
    }
    let match_ok = if c.handler_id >= 0 {
        handler_id == c.handler_id && c.url_key[..] == url_key
    } else if c.url_key.len > 0 || url_key.len > 0 {
        c.url_key[..] == url_key
    } else {
        handler_id < 0
    };
    guard match_ok else { return CacheLookup.Miss; }
    return server_internal::classify_cache_age(c, c.created_ms, now_ms);
}

// Stores rendered wire bytes into cache and updates the O(1) intrusive LRU list.
fn cache_store(
    c:            HttpRouteCache&,
    now_ms:       u64,
    wire_data:    const u8[:],
    handler_id:   i32         = -1,
    content_type: const u8[:] = "",
    url_key:      const u8[:] = "",
    etag:         const u8[:] = "",
) -> bool {
    c.is_updating = false;
    guard wire_data.len <= c.wire.cap
        && content_type.len <= c.content_type.cap
        && url_key.len <= c.url_key.cap
        && etag.len <= c.etag.cap else {
        return false;
    }
    server_internal::populate_cache_entry(c, now_ms, wire_data, handler_id, content_type, url_key, etag);

    for i in c.entry_slots.len {
        let g_idx = route_cache_entry_gidx(c, i);
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { continue; }
        let cur .= g_route_cache_entries[g_idx];
        if cur.is_valid && cur.handler_id == handler_id && cur.url_key[..] == url_key {
            server_internal::populate_cache_entry(cur, now_ms, wire_data, handler_id, content_type, url_key, etag);
            server_internal::touch_cache_lru(c, i as i32);
            return true;
        }
    }

    let new_idx = c.entry_slots.len as i32;
    if c.entry_slots.len < c.entry_slots.cap {
        let g_idx = g_route_cache_entries.len;
        g_route_cache_entries.push(CacheEntry { prev_lru: -1, next_lru: -1, .. });
        let _ = c.entry_slots.try_push(g_idx as i32);
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { return false; }
        server_internal::populate_cache_entry(
            g_route_cache_entries[g_idx], now_ms, wire_data, handler_id, content_type, url_key, etag,
        );
        g_route_cache_entries[g_idx].prev_lru = -1;
        g_route_cache_entries[g_idx].next_lru = -1;
        server_internal::attach_cache_lru_tail(c, new_idx);
    } else {
        let victim_idx: i32 = if c.lru_head >= 0 && c.lru_head < c.entry_slots.len { c.lru_head } else { 0 };
        server_internal::detach_cache_lru(c, victim_idx);
        let vg_idx = route_cache_entry_gidx(c, victim_idx);
        guard vg_idx >= 0 && vg_idx < g_route_cache_entries.len else { return false; }
        server_internal::populate_cache_entry(
            g_route_cache_entries[vg_idx], now_ms, wire_data, handler_id, content_type, url_key, etag,
        );
        g_route_cache_entries[vg_idx].prev_lru = -1;
        g_route_cache_entries[vg_idx].next_lru = -1;
        server_internal::attach_cache_lru_tail(c, victim_idx);
    }
    return true;
}

// Invalidates cache and resets intrusive LRU links.
fn cache_invalidate(c: HttpRouteCache&) {
    c.is_valid = false;
    c.is_updating = false;
    c.etag.clear();
    c.url_key.clear();
    c.wire.clear();
    for i in c.entry_slots.len {
        let g_idx = route_cache_entry_gidx(c, i);
        if g_idx >= 0 && g_idx < g_route_cache_entries.len {
            g_route_cache_entries[g_idx].is_valid = false;
            g_route_cache_entries[g_idx].wire.clear();
        }
    }
    c.lru_head = -1;
    c.lru_tail = -1;
}
