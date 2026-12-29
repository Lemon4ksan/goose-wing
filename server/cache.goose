// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// server/cache.goose
// Coalescing High-Throughput HTTP Route Cache (uWebSockets HttpCache.h).
// Protects endpoints from thundering herds by caching rendered HTTP wire responses.
// Uses dual-expiry windows (lower_expiry_ms, upper_expiry_ms):
// - lower_expiry_ms: Freshness window; requests served instantly from cache.
// - upper_expiry_ms: Maximum staleness; served during background refresh to prevent herd spikes.
// ============================================================================
// Coalescing HTTP Route Cache with Dual-Expiry Windows (server/cache.goose)
// ----------------------------------------------------------------------------
//   HttpRouteCache (LRU list + nest slots, lower_expiry_ms / upper_expiry_ms)
//     -> cache_lookup: HitFresh | HitStaleNeedsUpdate | Miss
//     -> cache_store / cache_invalidate
//
// Usage:
//   var cache = server::new_http_route_cache(1000, 5000);
//   let hit = server::cache_lookup(cache, now_ms, 10, "/items");
// ============================================================================
namespace wing_server;

import std;
import core;
import .internal;

namespace core = wing_core;
namespace server_internal = wing_server_internal;

// CacheLookup reports the freshness classification returned by `cache_lookup` for a
// dual-expiry `HttpRouteCache` entry (`lower_expiry_ms`, `upper_expiry_ms`).
enum CacheLookup {
    // Valid entry within `lower_expiry_ms`; serve `c.wire` directly without refreshing.
    HitFresh,
    // Valid entry past `lower_expiry_ms` but within `upper_expiry_ms`; caller may serve
    // stale bytes while triggering a single background refresh to avoid thundering herds.
    HitStaleNeedsUpdate,
    // No matching entry, entry expired past `upper_expiry_ms`, key exceeded capacity, or
    // cache belongs to another thread (`owner_tag` mismatch).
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
    slot_gens:       u64[..8]    = [],
    lru_head:        i32         = -1,
    lru_tail:        i32         = -1,
    owner_tag:       u64         = 0,
}

// Thread-local route cache backing pool and freelist; entries belong to `owner_tag`.
var g_route_cache_entries:    core::NestSlot<CacheEntry>[>..] = [];
var g_route_cache_free_state: core::NestFreeState             = core::NestFreeState { .. };

inline fn route_cache_entry_gidx(c: const HttpRouteCache&, idx: i64) -> i64 {
    guard c.owner_tag != 0 && c.owner_tag == server_internal::current_pool_thread_tag() else {
        return -1;
    }
    guard idx >= 0 && idx < c.entry_slots.len && idx < c.slot_gens.len else { return -1; }
    let h = core::NestHandle {
        slot_idx:   c.entry_slots[idx],
        generation: c.slot_gens[idx],
    };
    return core::nest_lookup(g_route_cache_entries[..], h);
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
        let hit .= g_route_cache_entries[g_idx].value;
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

inline fn reset_cache_entry_in_place(entry: CacheEntry&) {
    entry.is_valid = false;
    entry.prev_lru = -1;
    entry.next_lru = -1;
    entry.content_type.clear();
    entry.etag.clear();
    entry.url_key.clear();
    entry.wire.clear();
}

fn release_route_cache_slot(h: core::NestHandle) {
    let _ = core::nest_release_with(g_route_cache_entries[..], g_route_cache_free_state, h) { entry =>
        reset_cache_entry_in_place(entry);
    };
}

// Acquires a recycled route-cache slot in place (avoiding a 16.8 KiB CacheEntry by-value copy)
// or appends a fresh slot when the freelist is empty.
fn acquire_route_cache_slot_inplace() -> core::NestHandle, bool {
    let fs .= g_route_cache_free_state;
    guard fs.live_count >= 0 && fs.live_count < core::NEST_MAX_SLOTS && fs.hw_mark >= 0 else {
        return core::NestHandle { .. }, false;
    }
    let use_free = fs.free_head >= 0;
    if use_free || fs.hw_mark < g_route_cache_entries.len {
        let idx = if use_free { fs.free_head as i64 } else { fs.hw_mark as i64 };
        guard idx >= 0 && idx < g_route_cache_entries.len && idx < 0x7FFFFFFF else {
            return core::NestHandle { .. }, false;
        }
        let slot .= g_route_cache_entries[idx];
        let next_free = slot.next_idx;
        let _, ok = core::molt_arm(slot.molt);
        guard ok else { return core::NestHandle { .. }, false; }
        let gen = max<u64>(fs.next_gen, 1);
        slot.molt.generation = gen;
        fs.next_gen = core::molt_next_gen(gen);
        if use_free {
            fs.free_head = next_free;
        } else {
            fs.hw_mark = (idx + 1) as! i32;
        }
        slot.next_idx = core::NEST_INVALID_IDX;
        reset_cache_entry_in_place(slot.value);
        fs.live_count += 1;
        return core::NestHandle { slot_idx: idx, generation: gen }, true;
    }
    return core::nest_arena_acquire(
        g_route_cache_entries,
        g_route_cache_free_state,
        0,
        CacheEntry { prev_lru: -1, next_lru: -1, .. },
    );
}

fn push_new_cache_entry_slot(c: HttpRouteCache&) -> i64 {
    let h, ok = acquire_route_cache_slot_inplace();
    guard ok else { return -1; }
    // Defense(route-cache-trim-s51): Defer nest_arena_trim to cache_invalidate because cache_store
    // runs inside drain_pipelined_stream_turns while `rem: const u8[:]` is still live (Goose §5.1).
    guard c.entry_slots.try_push(h.slot_idx as i32) else {
        release_route_cache_slot(h);
        return -1;
    }
    guard c.slot_gens.try_push(h.generation) else {
        c.entry_slots.resize(c.entry_slots.len - 1);
        release_route_cache_slot(h);
        return -1;
    }
    return h.slot_idx;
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
        c.slot_gens.clear();
        c.lru_head = -1;
        c.lru_tail = -1;
        c.owner_tag = cur_tag;
    }

    for i in c.entry_slots.len {
        let g_idx = route_cache_entry_gidx(c, i);
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { continue; }
        let cur .= g_route_cache_entries[g_idx].value;
        if cur.is_valid && cur.handler_id == handler_id && cur.url_key[..] == url_key {
            server_internal::populate_cache_entry(cur, now_ms, wire_data, handler_id, content_type, url_key, etag);
            server_internal::touch_cache_lru(c, i as i32);
            return true;
        }
    }

    let new_idx = c.entry_slots.len as i32;
    if c.entry_slots.len < c.entry_slots.cap {
        let g_idx = push_new_cache_entry_slot(c);
        guard g_idx >= 0 && g_idx < g_route_cache_entries.len else { return false; }
        let entry .= g_route_cache_entries[g_idx].value;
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
            g_route_cache_entries[vg_idx].value, now_ms, wire_data, handler_id, content_type, url_key, etag,
        );
        g_route_cache_entries[vg_idx].value.prev_lru = -1;
        g_route_cache_entries[vg_idx].value.next_lru = -1;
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
        let slot_n = min(c.entry_slots.len, c.slot_gens.len);
        for i in slot_n {
            guard i < c.entry_slots.len && i < c.slot_gens.len else { break; }
            let h = core::NestHandle {
                slot_idx:   c.entry_slots[i],
                generation: c.slot_gens[i],
            };
            // Defense(RouteCacheDoubleFree): Clear generation before recycling so copied
            // HttpRouteCache handles fail ownership validation instead of double-freeing.
            release_route_cache_slot(h);
        }
        if g_route_cache_entries.len > 8 {
            let _ = core::nest_arena_trim(g_route_cache_entries, g_route_cache_free_state);
        }
    }
    c.entry_slots.clear();
    c.slot_gens.clear();
    c.lru_head = -1;
    c.lru_tail = -1;
    c.owner_tag = 0;
}
