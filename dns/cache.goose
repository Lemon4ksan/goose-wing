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
import core.math;
import core.ufcs_base;
import rfc.dns;
import .svcb;
import .wire;
import .internal;

namespace core = wing_core;
namespace dns_internal = wing_dns_internal;
namespace rfc = wing_rfc;

// ---- DNS Cache with TTL, Negative Caching, and SWR (RFC 1035, 2308, 5861)

const DNS_CACHE_CAPACITY: i64 = 128;

// Freshness classification returned by DNS Cache and AddrCache lookups (RFC 1035, 2308, 5861).
// Cache evaluates all three states (positive entries can be Stale during stale_ttl_sec grace).
// AddrCache never returns Stale; it returns only Fresh or Expired.
enum CacheStatus {
    // Elapsed time since inserted_at_sec is strictly less than the effective TTL. Safe to serve directly.
    Fresh,
    // Positive Cache entry is past TTL but within ttl + stale_ttl_sec. May be served while revalidating.
    // Never returned for negative entries or by AddrCache.
    Stale,
    // Entry is absent, past its stale window, has zero TTL, or inserted_at_sec is ahead of now_sec.
    Expired,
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
// Unlike lookup_mut, does not update lru_tick/LRU order and does not invalidate expired entries.
// Returns (null, Expired) when missing or expired.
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
// Unlike lookup, lazily detaches and marks Expired matches invalid on lookup.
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

// ---- Compact O(1) Address Cache with Negative Quota (RFC 1035, 2308) ----

const ADDR_CACHE_CAPACITY:        i64 = 1024;
const ADDR_CACHE_BUCKETS:         i64 = 2048;
const ADDR_CACHE_BUCKET_MASK:     u64 = 2047;
const ADDR_CACHE_DEFAULT_MAX_NEG: i64 = 128;

// Compact DNS A/AAAA address cache entry (~384 B, excluding HTTPS/SVCB/ECH payloads).
struct AddrCacheEntry {
    domain:          u8[..255]   = [],
    qtype:           u16         = rfc::DNS_QTYPE_A,
    rcode:           u8          = rfc::DNS_RCODE_NOERROR,
    is_negative:     bool        = false,
    ipv4:            u32[..4]    = [],
    ipv6:            u8[16][..4] = [],
    inserted_at_sec: i64         = 0,
    ttl_sec:         u32         = 300,
}

struct AddrCacheSlot {
    entry:    AddrCacheEntry = AddrCacheEntry { .. },
    key_hash: u64            = 0,
    lru_prev: i16            = -1,
    lru_next: i16            = -1,
    valid:    bool           = false,
}

// O(1) open-addressed address cache (1024 entries) with separate positive/negative LRU lists.
// Defense(dns-nxdomain-quota): Caps negative entries at `max_negative_entries` and prevents
// negative inserts from evicting fresh unrelated positive entries so NXDOMAIN floods cannot
// flush hot positive entries.
struct AddrCache {
    max_negative_entries: i64                = ADDR_CACHE_DEFAULT_MAX_NEG,
    buckets:              i16[2048]          = [-1; 2048],
    pos_head:             i16                = -1,
    pos_tail:             i16                = -1,
    pos_count:            i64                = 0,
    neg_head:             i16                = -1,
    neg_tail:             i16                = -1,
    neg_count:            i64                = 0,
    free_head:            i16                = -1,
    slots:                AddrCacheSlot[>..] = [],
}

checkfree fn addr_cache_capacity(cache: const AddrCache&) -> i64 {
    let _ = cache;
    return ADDR_CACHE_CAPACITY;
}

checkfree fn addr_cache_hash_key(domain: const u8[:], qtype: u16) -> u64 {
    var h: u32 = core::FNV1A_32_OFFSET;
    for b in domain {
        let lo = if b >= 'A' && b <= 'Z' { b | 0x20 } else { b };
        h = (h ^ lo) * core::FNV1A_32_PRIME;
    }
    return core::flat_index_hash_u64(h ^ ((qtype as u64) << 32) ^ ((domain.len as u64) << 48));
}

checkfree inline fn addr_entry_is_fresh(e: const AddrCacheEntry&, now_sec: i64) -> bool {
    guard e.ttl_sec > 0 && now_sec >= e.inserted_at_sec else { return false; }
    let elapsed = (now_sec as u64) - (e.inserted_at_sec as u64);
    return elapsed < e.ttl_sec;
}

checkfree fn addr_cache_find_slot(
    cache:    const AddrCache&,
    domain:   const u8[:],
    qtype:    u16,
    key_hash: u64,
) -> i16 {
    var pos = (key_hash & ADDR_CACHE_BUCKET_MASK) as i64;
    for _ in ADDR_CACHE_BUCKETS {
        let s_idx = cache.buckets[pos & 2047];
        if s_idx < 0 { return -1; }
        let idx = s_idx as i64;
        guard idx >= 0 && idx < cache.slots.len else { return -1; }
        let slot .= cache.slots[idx];
        if slot.valid && slot.key_hash == key_hash && slot.entry.qtype == qtype &&
            slot.entry.domain[..].eq_ascii_fold(domain) {
            return s_idx;
        }
        pos = (pos + 1) & 2047;
    }
    return -1;
}

checkfree fn addr_cache_bucket_insert(cache: AddrCache&, slot_idx: i16, key_hash: u64) -> bool {
    var pos = (key_hash & ADDR_CACHE_BUCKET_MASK) as i64;
    for _ in ADDR_CACHE_BUCKETS {
        let idx = pos & 2047;
        if cache.buckets[idx] < 0 {
            cache.buckets[idx] = slot_idx;
            return true;
        }
        pos = (pos + 1) & 2047;
    }
    return false;
}

checkfree fn addr_cache_bucket_remove(cache: AddrCache&, slot_idx: i16, key_hash: u64) {
    var pos = (key_hash & ADDR_CACHE_BUCKET_MASK) as i64;
    var found = -1 as i64;
    for _ in ADDR_CACHE_BUCKETS {
        let idx = pos & 2047;
        let cur = cache.buckets[idx];
        if cur < 0 { return; }
        if cur == slot_idx {
            found = idx;
            break;
        }
        pos = (pos + 1) & 2047;
    }
    guard found >= 0 else { return; }
    cache.buckets[found & 2047] = -1;
    var hole = found;
    var j = (hole + 1) & 2047;
    for _ in ADDR_CACHE_BUCKETS {
        let j_idx = j & 2047;
        let cand = cache.buckets[j_idx];
        if cand < 0 { break; }
        let c_slot = cand as i64;
        guard c_slot >= 0 && c_slot < cache.slots.len else { break; }
        let home = (cache.slots[c_slot].key_hash & ADDR_CACHE_BUCKET_MASK) as i64;
        if ((hole - home) & 2047) < ((j - home) & 2047) {
            cache.buckets[hole & 2047] = cand;
            cache.buckets[j_idx] = -1;
            hole = j;
        }
        j = (j + 1) & 2047;
    }
}

checkfree fn addr_cache_lru_detach(cache: AddrCache&, slot_idx: i16, is_neg: bool) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < cache.slots.len else { return; }
    let prev = cache.slots[idx].lru_prev;
    let next = cache.slots[idx].lru_next;
    if prev >= 0 {
        let p_i = prev as i64;
        if p_i >= 0 && p_i < cache.slots.len { cache.slots[p_i].lru_next = next; }
    } else if is_neg {
        if cache.neg_head == slot_idx { cache.neg_head = next; }
    } else if cache.pos_head == slot_idx {
        cache.pos_head = next;
    }
    if next >= 0 {
        let n_i = next as i64;
        if n_i >= 0 && n_i < cache.slots.len { cache.slots[n_i].lru_prev = prev; }
    } else if is_neg {
        if cache.neg_tail == slot_idx { cache.neg_tail = prev; }
    } else if cache.pos_tail == slot_idx {
        cache.pos_tail = prev;
    }
    cache.slots[idx].lru_prev = -1;
    cache.slots[idx].lru_next = -1;
    if is_neg {
        cache.neg_count = goose_core::sub_sat_i64(cache.neg_count, 1);
    } else {
        cache.pos_count = goose_core::sub_sat_i64(cache.pos_count, 1);
    }
}

checkfree fn addr_cache_lru_attach_tail(cache: AddrCache&, slot_idx: i16, is_neg: bool) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < cache.slots.len else { return; }
    let tail = if is_neg { cache.neg_tail } else { cache.pos_tail };
    cache.slots[idx].lru_prev = tail;
    cache.slots[idx].lru_next = -1;
    let t_i = tail as i64;
    if t_i >= 0 && t_i < cache.slots.len {
        cache.slots[t_i].lru_next = slot_idx;
    } else if is_neg {
        cache.neg_head = slot_idx;
    } else {
        cache.pos_head = slot_idx;
    }
    if is_neg {
        cache.neg_tail = slot_idx;
        cache.neg_count = goose_core::add_sat_i64(cache.neg_count, 1);
    } else {
        cache.pos_tail = slot_idx;
        cache.pos_count = goose_core::add_sat_i64(cache.pos_count, 1);
    }
}

checkfree fn addr_cache_evict_slot(cache: AddrCache&, slot_idx: i16) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < cache.slots.len && cache.slots[idx].valid else { return; }
    let is_neg = cache.slots[idx].entry.is_negative;
    let kh = cache.slots[idx].key_hash;
    addr_cache_lru_detach(cache, slot_idx, is_neg);
    addr_cache_bucket_remove(cache, slot_idx, kh);
    cache.slots[idx].valid = false;
}

checkfree fn addr_cache_push_free(cache: AddrCache&, slot_idx: i16) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < cache.slots.len else { return; }
    cache.slots[idx].lru_next = cache.free_head;
    cache.slots[idx].lru_prev = -1;
    cache.free_head = slot_idx;
}

fn addr_cache_acquire_slot(cache: AddrCache&, entry: const AddrCacheEntry&) -> i16 {
    if entry.is_negative {
        let neg_cap = clamp(cache.max_negative_entries, 0, ADDR_CACHE_CAPACITY);
        guard neg_cap > 0 else { return -1; }
        if cache.neg_count >= neg_cap {
            let victim = cache.neg_head;
            guard victim >= 0 else { return -1; }
            addr_cache_evict_slot(cache, victim);
            return victim;
        }
    }
    if cache.free_head >= 0 {
        let slot_idx = cache.free_head;
        let idx = slot_idx as i64;
        guard idx >= 0 && idx < cache.slots.len else { return -1; }
        cache.free_head = cache.slots[idx].lru_next;
        return slot_idx;
    }
    if cache.slots.len < ADDR_CACHE_CAPACITY {
        let slot_idx = cache.slots.len as i16;
        cache.slots.push(AddrCacheSlot { .. });
        return slot_idx;
    }
    if cache.neg_count > 0 && cache.neg_head >= 0 {
        let victim = cache.neg_head;
        addr_cache_evict_slot(cache, victim);
        return victim;
    }
    if entry.is_negative {
        let p_head = cache.pos_head as i64;
        if p_head >= 0 && p_head < cache.slots.len &&
            !addr_entry_is_fresh(cache.slots[p_head].entry, entry.inserted_at_sec) {
            let victim = cache.pos_head;
            addr_cache_evict_slot(cache, victim);
            return victim;
        }
        return -1;
    }
    let victim = cache.pos_head;
    guard victim >= 0 else { return -1; }
    addr_cache_evict_slot(cache, victim);
    return victim;
}

checkfree inline fn addr_cache_alt_qtype(qtype: u16) -> u16 {
    if qtype == rfc::DNS_QTYPE_AAAA { return rfc::DNS_QTYPE_A; }
    if qtype == rfc::DNS_QTYPE_A { return rfc::DNS_QTYPE_AAAA; }
    return 0;
}

checkfree fn addr_cache_invalidate_alt_conflicts(
    cache: AddrCache&,
    entry: const AddrCacheEntry&,
) {
    let alt_qtype = addr_cache_alt_qtype(entry.qtype);
    guard alt_qtype != 0 else { return; }
    let akh = addr_cache_hash_key(entry.domain[..], alt_qtype);
    let alt_slot = addr_cache_find_slot(cache, entry.domain[..], alt_qtype, akh);
    let aidx = alt_slot as i64;
    guard aidx >= 0 && aidx < cache.slots.len else { return; }
    let cur .= cache.slots[aidx].entry;
    let in_is_nx = entry.is_negative && entry.rcode == rfc::DNS_RCODE_NXDOMAIN;
    let cur_is_nx = cur.is_negative && cur.rcode == rfc::DNS_RCODE_NXDOMAIN;
    let should_drop = (!entry.is_negative && cur_is_nx) || (in_is_nx && !cur.is_negative);
    if should_drop {
        addr_cache_evict_slot(cache, alt_slot);
        addr_cache_push_free(cache, alt_slot);
    }
}

// Inserts or updates a compact address cache entry in O(1), enforcing the negative quota.
fn addr_cache_insert(cache: AddrCache&, entry: const AddrCacheEntry&) -> bool {
    guard entry.domain.len > 0 && entry.domain.len <= 255 else { return false; }
    addr_cache_invalidate_alt_conflicts(cache, entry);
    let kh = addr_cache_hash_key(entry.domain[..], entry.qtype);
    let existing = addr_cache_find_slot(cache, entry.domain[..], entry.qtype, kh);
    if entry.ttl_sec == 0 {
        if existing >= 0 {
            addr_cache_evict_slot(cache, existing);
            addr_cache_push_free(cache, existing);
        }
        return false;
    }
    if existing >= 0 {
        let ex_i = existing as i64;
        guard ex_i >= 0 && ex_i < cache.slots.len else { return false; }
        if cache.slots[ex_i].entry.is_negative == entry.is_negative {
            addr_cache_lru_detach(cache, existing, entry.is_negative);
            cache.slots[ex_i].entry = entry;
            addr_cache_lru_attach_tail(cache, existing, entry.is_negative);
            return true;
        }
        addr_cache_evict_slot(cache, existing);
        addr_cache_push_free(cache, existing);
    }

    let slot_idx = addr_cache_acquire_slot(cache, entry);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < cache.slots.len else { return false; }
    cache.slots[idx] = AddrCacheSlot {
        entry:    entry,
        key_hash: kh,
        lru_prev: -1,
        lru_next: -1,
        valid:    true,
    };
    guard addr_cache_bucket_insert(cache, slot_idx, kh) else {
        cache.slots[idx].valid = false;
        addr_cache_push_free(cache, slot_idx);
        return false;
    }
    addr_cache_lru_attach_tail(cache, slot_idx, entry.is_negative);
    return true;
}

// Looks up a cached address entry in O(1) without mutating LRU state.
// Unlike Cache.lookup, never returns Stale and also falls back to a fresh NXDOMAIN for the
// paired A/AAAA qtype when the exact qtype misses.
checkfree fn addr_cache_lookup(
    cache:   const AddrCache&,
    domain:  const u8[:],
    qtype:   u16,
    now_sec: i64,
) -> AddrCacheEntry, CacheStatus {
    guard domain.len > 0 && domain.len <= 255 else {
        return AddrCacheEntry { .. }, CacheStatus.Expired;
    }
    let kh = addr_cache_hash_key(domain, qtype);
    let s_idx = addr_cache_find_slot(cache, domain, qtype, kh);
    let idx = s_idx as i64;
    if idx >= 0 && idx < cache.slots.len {
        let e .= cache.slots[idx].entry;
        if addr_entry_is_fresh(e, now_sec) {
            return e, CacheStatus.Fresh;
        }
        return AddrCacheEntry { .. }, CacheStatus.Expired;
    }
    let alt_qtype = addr_cache_alt_qtype(qtype);
    if alt_qtype != 0 {
        let akh = addr_cache_hash_key(domain, alt_qtype);
        let as_idx = addr_cache_find_slot(cache, domain, alt_qtype, akh);
        let aidx = as_idx as i64;
        if aidx >= 0 && aidx < cache.slots.len {
            let ae .= cache.slots[aidx].entry;
            if ae.is_negative && ae.rcode == rfc::DNS_RCODE_NXDOMAIN && addr_entry_is_fresh(ae, now_sec) {
                return ae, CacheStatus.Fresh;
            }
        }
    }
    return AddrCacheEntry { .. }, CacheStatus.Expired;
}

// Looks up a cached address entry in O(1), promoting fresh hits to MRU tail and evicting expired slots.
// Unlike Cache.lookup_mut, never returns Stale and checks the paired A/AAAA qtype for fresh NXDOMAIN.
checkfree fn addr_cache_lookup_mut(
    cache:   AddrCache&,
    domain:  const u8[:],
    qtype:   u16,
    now_sec: i64,
) -> AddrCacheEntry, CacheStatus {
    guard domain.len > 0 && domain.len <= 255 else {
        return AddrCacheEntry { .. }, CacheStatus.Expired;
    }
    let kh = addr_cache_hash_key(domain, qtype);
    let s_idx = addr_cache_find_slot(cache, domain, qtype, kh);
    let idx = s_idx as i64;
    if idx >= 0 && idx < cache.slots.len {
        let e = cache.slots[idx].entry;
        if addr_entry_is_fresh(e, now_sec) {
            addr_cache_lru_detach(cache, s_idx, e.is_negative);
            addr_cache_lru_attach_tail(cache, s_idx, e.is_negative);
            return e, CacheStatus.Fresh;
        }
        addr_cache_evict_slot(cache, s_idx);
        addr_cache_push_free(cache, s_idx);
        return AddrCacheEntry { .. }, CacheStatus.Expired;
    }
    let alt_qtype = addr_cache_alt_qtype(qtype);
    if alt_qtype != 0 {
        let akh = addr_cache_hash_key(domain, alt_qtype);
        let as_idx = addr_cache_find_slot(cache, domain, alt_qtype, akh);
        let aidx = as_idx as i64;
        if aidx >= 0 && aidx < cache.slots.len {
            let ae = cache.slots[aidx].entry;
            if ae.is_negative && ae.rcode == rfc::DNS_RCODE_NXDOMAIN {
                if addr_entry_is_fresh(ae, now_sec) {
                    addr_cache_lru_detach(cache, as_idx, true);
                    addr_cache_lru_attach_tail(cache, as_idx, true);
                    return ae, CacheStatus.Fresh;
                }
                addr_cache_evict_slot(cache, as_idx);
                addr_cache_push_free(cache, as_idx);
            }
        }
    }
    return AddrCacheEntry { .. }, CacheStatus.Expired;
}
