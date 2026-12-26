// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation DNS cache with TTL, RFC 2308 negative caching, and SWR (RFC 1035, 2308, 5861).
// Backed by an intrusive doubly-linked LRU list and monotonic `lru_tick` over a 128-entry array.
// ============================================================================
// DNS Cache with TTL, Negative Caching, and SWR (dns/cache.goose)
// ----------------------------------------------------------------------------
//   Cache.entries[..128] + intrusive doubly-linked LRU (lru_head <-> lru_tail)
//     -> insert: invalidate conflicts -> find/alloc/evict slot -> place at tail
//     -> lookup: scan/match (domain, qtype) -> Fresh / Stale / Expired
//
// Usage:
//   var cache = dns::Cache { .. };
//   cache.insert(entry);
//   let hit, status = cache.lookup("example.com", rfc::DNS_QTYPE_A, now_sec);
// ============================================================================
namespace wing_dns;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.dns;
import .svcb;
import .wire;
import .internal;

namespace core = wing_core;
namespace dns_internal = wing_dns_internal;
namespace rfc = wing_rfc;

// ---- DNS Cache with TTL, Negative Caching, and SWR (RFC 1035, 2308, 5861)

const DNS_CACHE_CAPACITY: i64 = 128;

enum CacheStatus {
    Fresh,   // Within TTL
    Stale,   // Expired past TTL, but within stale-while-revalidate window
    Expired, // Beyond stale window or not found
}

struct CacheEntry {
    domain:           u8[..255]        = [],
    qtype:            u16              = rfc::DNS_QTYPE_A,
    rcode:            u8               = rfc::DNS_RCODE_NOERROR,
    is_negative:      bool             = false,
    ipv4_hints:       u32[..8]         = [],
    ipv6_hints:       u8[16][..8]      = [],
    https_records:    HttpsRecord[..4] = [],
    inserted_at_sec:  i64              = 0,
    ttl_sec:          u32              = 300,
    stale_ttl_sec:    u32              = 86400, // 24-hour max stale grace period
    negative_ttl_sec: u32              = 0,     // RFC 2308: min(SOA RR TTL, SOA.MINIMUM)
    valid:            bool             = false,
    lru_tick:         u64              = 0,
    lru_prev:         i32              = -1,
    lru_next:         i32              = -1,
}

struct Cache {
    entries:   CacheEntry[..128] = [],
    lru_clock: u64               = 0,
    lru_head:  i32               = -1,
    lru_tail:  i32               = -1,
}

// Looks up a cached entry (positive or RFC 2308 negative) by domain and query type (read-only).
fn lookup(
    cache:   const Cache&,
    domain:  const u8[:],
    qtype:   u16,
    now_sec: i64,
) -> const CacheEntry?, CacheStatus {
    let slot, status = dns_internal::find_cache_slot(cache, domain, qtype, now_sec);
    let idx: i64 = slot;
    guard idx >= 0 && idx < cache.entries.len && status != CacheStatus.Expired else {
        return null, CacheStatus.Expired;
    }
    return cache.entries[idx], status;
}

// Looks up a cached entry (positive or RFC 2308 negative), updating `lru_tick` and LRU recency on hit.
// Lazily invalidates expired matches.
fn lookup_mut(
    cache:   Cache&,
    domain:  const u8[:],
    qtype:   u16,
    now_sec: i64,
) -> const CacheEntry?, CacheStatus {
    let slot, status = dns_internal::find_cache_slot(cache, domain, qtype, now_sec);
    let idx: i64 = slot;
    guard idx >= 0 && idx < cache.entries.len else { return null, CacheStatus.Expired; }
    if status == CacheStatus.Expired {
        dns_internal::detach_lru(cache, slot);
        cache.entries[idx].valid = false;
        return null, CacheStatus.Expired;
    }
    dns_internal::bump_cache_lru_tick(cache, slot);
    return cache.entries[idx], status;
}

// Inserts or refreshes a DNS cache entry, updating `lru_tick` and evicting the LRU entry when full.
fn insert(cache: Cache&, entry: const CacheEntry&) {
    let eff_ttl = dns_internal::effective_entry_ttl(entry);
    if eff_ttl == 0 {
        // RFC 1035 Section 4.1.3 / RFC 2308 Section 5: zero TTL prohibits caching
        dns_internal::invalidate_conflicting_cache_entries(cache, entry);
        return;
    }
    dns_internal::invalidate_conflicting_cache_entries(cache, entry);

    cache.lru_clock = goose_core::add_sat_u64(cache.lru_clock, 1);
    var norm = entry;
    norm.valid = true;
    norm.lru_tick = cache.lru_clock;
    if norm.is_negative {
        norm.ttl_sec = eff_ttl;
        norm.negative_ttl_sec = eff_ttl;
    }

    for &e, i in cache.entries {
        if !e.valid {
            dns_internal::place_entry_at_tail(cache, i as i32, norm);
            return;
        }
    }

    let new_idx = cache.entries.len as i32;
    if cache.entries.try_push(norm) {
        dns_internal::init_slot_at_tail(cache, new_idx);
        return;
    }

    let victim_idx: i32 = if cache.lru_head >= 0 && cache.lru_head < cache.entries.len {
        cache.lru_head
    } else {
        0
    };
    dns_internal::detach_lru(cache, victim_idx);
    dns_internal::place_entry_at_tail(cache, victim_idx, norm);
}

// Inserts an RFC 2308 negative cache entry (NXDOMAIN or NODATA) with TTL = min(soa_rr_ttl, soa_minimum).
fn insert_negative(
    cache:       Cache&,
    domain:      const u8[:],
    qtype:       u16,
    rcode:       u8,
    soa_rr_ttl:  u32,
    soa_minimum: u32,
    now_sec:     i64,
) -> bool {
    guard domain.len > 0 && domain.len <= 255 else { return false; }
    let valid_rcode = rcode == rfc::DNS_RCODE_NXDOMAIN || rcode == rfc::DNS_RCODE_NOERROR;
    guard valid_rcode else { return false; }
    let neg_ttl = min(soa_rr_ttl, soa_minimum);
    guard neg_ttl > 0 else { return false; }

    var entry = CacheEntry {
        qtype:            qtype,
        rcode:            rcode,
        is_negative:      true,
        inserted_at_sec:  now_sec,
        ttl_sec:          neg_ttl,
        stale_ttl_sec:    0,
        negative_ttl_sec: neg_ttl,
        valid:            true,
        ..
    };
    guard entry.domain.try_set(domain) else { return false; }
    insert(cache, entry);
    return true;
}

// Caches a parsed DNS response (positive A/AAAA/HTTPS or RFC 2308 NXDOMAIN/NODATA negative).
fn cache_response(cache: Cache&, resp: const Response&, now_sec: i64) -> bool {
    guard resp.is_response && !resp.truncated && resp.extended_rcode == resp.rcode else {
        return false;
    }
    let has_cacheable_rr = (resp.a_records.len | resp.aaaa_records.len | resp.https_records.len) > 0;
    let has_positive_rr = has_cacheable_rr ||
        (resp.svcb_records.len | resp.txt_records.len | resp.srv_records.len |
         resp.mx_records.len | resp.ns_records.len | resp.ptr_records.len |
         resp.soa_records.len) > 0;
    let is_nodata = resp.rcode == rfc::DNS_RCODE_NOERROR &&
        (resp.answer_count == 0 || (!resp.has_terminal_answer && !has_positive_rr));
    if resp.rcode == rfc::DNS_RCODE_NXDOMAIN || is_nodata {
        guard !resp.has_error_cname && resp.has_negative_ttl && resp.negative_ttl_sec > 0 else {
            return false;
        }
        return insert_negative(
            cache, resp.qname[..], resp.qtype, resp.rcode,
            resp.negative_ttl_sec, resp.negative_ttl_sec, now_sec,
        );
    }
    guard has_cacheable_rr && resp.rcode == rfc::DNS_RCODE_NOERROR && resp.min_ttl_sec > 0 else {
        return false;
    }
    var entry = CacheEntry {
        qtype:           resp.qtype,
        rcode:           resp.rcode,
        is_negative:     false,
        inserted_at_sec: now_sec,
        ttl_sec:         resp.min_ttl_sec,
        valid:           true,
        ..
    };
    guard entry.domain.try_set(resp.qname[..]) else { return false; }
    for ip4 in resp.a_records {
        guard entry.ipv4_hints.try_push(ip4) else { return false; }
    }
    for ip6 in resp.aaaa_records {
        guard entry.ipv6_hints.try_push(ip6) else { return false; }
    }
    for &hr in resp.https_records {
        guard entry.https_records.try_push(hr) else { return false; }
    }
    insert(cache, entry);
    return true;
}
