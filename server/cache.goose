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
    owner_tag:       u64         = 0,
}

// Thread-local route cache backing pool and freelist; entries belong to `owner_tag`.
var g_route_cache_entries: CacheEntry[>..] = [];
var g_route_cache_free:    i32[>..<]       = [];

inline fn route_cache_entry_gidx(c: const HttpRouteCache&, idx: i64) -> i64 {
    guard c.owner_tag != 0 && c.owner_tag == server_internal::current_pool_thread_tag() else {
        return -1;
    }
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
    if c.entry_slots.len > 0 &&
        (c.owner_tag == 0 || c.owner_tag != server_internal::current_pool_thread_tag()) {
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

fn alloc_route_cache_entry_gidx() -> i64 {
    if g_route_cache_free.len > 0 {
        let popped = g_route_cache_free.pop() as i64;
        if popped >= 0 && popped < g_route_cache_entries.len {
            return popped;
        }
    }
    let g_idx = g_route_cache_entries.len;
    g_route_cache_entries.push(CacheEntry { prev_lru: -1, next_lru: -1, .. });
    return g_idx;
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
    let cur_tag = server_internal::current_pool_thread_tag();
    if c.owner_tag != cur_tag {
        c.entry_slots.clear();
        c.lru_head = -1;
        c.lru_tail = -1;
        c.owner_tag = cur_tag;
    }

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
        let g_idx = alloc_route_cache_entry_gidx();
        guard c.entry_slots.try_push(g_idx as i32) else {
            g_route_cache_free.push(g_idx as i32);
            return false;
        }
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { return false; }
        let entry .= g_route_cache_entries[g_idx];
        server_internal::populate_cache_entry(entry, now_ms, wire_data, handler_id, content_type, url_key, etag);
        entry.prev_lru = -1;
        entry.next_lru = -1;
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

// Invalidates cache, recycles backing entries onto the thread-local freelist, and resets LRU links.
fn cache_invalidate(c: HttpRouteCache&) {
    c.is_valid = false;
    c.is_updating = false;
    c.etag.clear();
    c.url_key.clear();
    c.wire.clear();
    if c.owner_tag != 0 && c.owner_tag == server_internal::current_pool_thread_tag() {
        for i in c.entry_slots.len {
            let g_idx = route_cache_entry_gidx(c, i);
            guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { continue; }
            let entry .= g_route_cache_entries[g_idx];
            entry.is_valid = false;
            entry.prev_lru = -1;
            entry.next_lru = -1;
            entry.content_type.clear();
            entry.etag.clear();
            entry.url_key.clear();
            entry.wire.clear();
            g_route_cache_free.push(g_idx as i32);
        }
    }
    c.entry_slots.clear();
    c.lru_head = -1;
    c.lru_tail = -1;
    c.owner_tag = 0;
}
