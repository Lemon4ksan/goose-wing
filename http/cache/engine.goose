// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9111: HTTP Caching engine, transaction state machine, and storage coordinator.
// Implements lookup, freshness evaluation, conditional revalidation, 304 header merge,
// cascade invalidation for unsafe methods, single-flight request collapsing, and O(1) LRU eviction.
// === HTTP Cache Engine (http/cache/engine.goose, RFC 9111) ===
//
//   Request -> lookup -> LookupDecision (Hit / Revalidate / Miss)
//   Response -> on_response -> store / freshen 304 / invalidate
//   CacheWriters coordinates single-flight collapsing and lock expiry
//
// Usage:
//   let dec = cache.lookup(req, now_sec);
//   let rdec = cache.on_response(req, resp, ts);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.request;
import http.response;
import http.headers;
import http.novarysearch;
import http.cache.cache_control;
import http.cache.freshness;
import http.cache.validators;
import http.cache.cache_groups;
import http.targeted_cache;
import http.status_diagnostics;
import http.cache.internal;
import http.cache.store_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- cache options ---------------------------------------------------------

// Default per-entry body storage cap (64 KiB) and static cache entry count.
const DEFAULT_CACHE_MAX_BODY_BYTES: i64 = 65536;

// Configuration options governing cache storage limits, heuristics, and sharing mode.
struct CacheOptions {
    shared:                bool     = false,
    cache_private:         bool     = false,
    cache_set_cookie:      bool     = false,
    heuristic_fraction:    i64      = 10,
    immutable_min_ttl_sec: i64      = 31536000,
    ignore_cargo_cult:     bool     = true,
    max_entry_size:        i64      = DEFAULT_CACHE_MAX_BODY_BYTES,
    target_name:           u8[..48] = [],
}

// ---- cached entry model ----------------------------------------------------

// Cached HTTP representation including headers, body, Vary invariants, and intrusive LRU pointers.
struct CachedEntry {
    url_hash:          u32             = 0,
    url:               u8[..2048]      = [],
    method:            u8[..16]        = "GET",
    status_code:       i32             = 200,
    headers:           HeaderMap       = HeaderMap { .. },
    cc:                CacheControl    = CacheControl { .. },
    etag:              EntityTag       = EntityTag { .. },
    last_modified_sec: i64             = 0,
    timestamps:        CacheTimestamps = CacheTimestamps { .. },
    vary:              VarySnapshot    = VarySnapshot { .. },
    nvs:               NoVarySearch    = NoVarySearch { .. },
    body:              u8[..65536]     = [],
    head_only:         bool            = false,
    security_zeroed:   bool            = false,
    is_valid:          bool            = false,
    prev_lru:          i32             = -1,
    next_lru:          i32             = -1,
}

// ---- lookup and response decisions -----------------------------------------

// Classification of an RFC 9111 cache lookup outcome in `LookupMeta.kind` and
// `LookupDecision.kind`. Defaults to `Miss`. Unlike `ResponseDecisionKind` (which describes
// what to do with a freshly received response), this enum describes whether a request can be
// satisfied from stored cache state before touching the network.
enum LookupResultKind {
    // Cached response can be served (fresh entry, stale entry eligible for background revalidation,
    // or stale entry permitted by request max-stale without background revalidation).
    Hit,
    // Entry matched but cannot be served without validation (stale entry, or fresh entry when
    // no-cache requires validation); send conditional headers (`If-None-Match`/`If-Modified-Since`).
    Revalidate,
    // No usable cached entry (or request carried `no-store` / unsupported method); fetch upstream.
    Miss,
    // Request carried `only-if-cached` and no servable cached entry exists (either absent or
    // matching but unservable); caller should return 504 Gateway Timeout.
    Fail504,
}

// Slim metadata result for in-place cache lookup (`lookup_into`), avoiding ~92 KiB zeroing.
struct LookupMeta {
    kind:                     LookupResultKind = LookupResultKind.Miss,
    entry_idx:                i64              = -1,
    status_code:              i32              = 0,
    revalidate_in_background: bool             = false,
}

// Result of a cache lookup operation.
struct LookupDecision {
    kind:                     LookupResultKind = LookupResultKind.Miss,
    entry_idx:                i64              = -1,
    conditional_headers:      HeaderMap        = HeaderMap { .. },
    status_code:              i32              = 0,
    revalidate_in_background: bool             = false,
    cached_response:          Response         = Response { .. },
}

// Classification of `on_response` cache action in `ResponseDecision.kind`.
// Defaults to `PassThrough`. Unlike `LookupResultKind` (pre-network decision), this enum tells
// callers whether the cache stored, freshened, or bypassed the received response.
enum ResponseDecisionKind {
    // Response met caching rules and was stored in the cache; return `decision.response`.
    StoreAndReturn,
    // Returned the cached entry: either a 304 Not Modified response merged fresh headers into it,
    // or stale-if-error served the existing cached entry (for example, on 503) without refreshing.
    FreshenAndReturn,
    // Response was not stored or freshened (unsafe method, non-cacheable, error, or invalid index).
    PassThrough,
}

// Result of evaluating a network response against caching policies.
struct ResponseDecision {
    kind:      ResponseDecisionKind = ResponseDecisionKind.PassThrough,
    entry_idx: i64                  = -1,
    response:  Response             = Response { .. },
}

// ---- writers / single-flight request collapsing ----------------------------

// State of a single-flight `WriterSlot` used by `CacheWriters` to collapse concurrent misses.
// `acquire_at` transitions slots to `Waiting` and preempts expired `Waiting` slots directly
// (marking `stale_writer = true` without assigning `AgeTimeout`). `AgeTimeout` is defined for
// callers passing it to `release_with_status`, and is not emitted by `http/cache/` itself.
// Defaults to `Idle`.
enum CacheLockStatus {
    // Slot has never been acquired or was reset; available immediately.
    Idle,
    // A leader request currently holds the write lock until `acquired_at_ms + age_timeout_ms`.
    Waiting,
    // Previous leader stored or freshened the response (`finalize_inflight_cache_writer`).
    Done,
    // Previous leader received a 5xx response without storing; eligible for immediate re-acquire.
    TransientError,
    // Previous leader aborted or returned a non-cacheable non-5xx response; slot is reusable.
    GiveUp,
    // Defined for caller-supplied `release_with_status` calls; not emitted by `http/cache/`.
    AgeTimeout,
}

struct WriterSlot {
    key_hash:       u64             = 0,
    active:         bool            = false,
    acquired_at_ms: i64             = 0,
    age_timeout_ms: i64             = 10000,
    status:         CacheLockStatus = CacheLockStatus.Idle,
    stale_writer:   bool            = false,
}

struct CacheWriterFlight {
    key:          u8[..2048] = [],
    is_active:    bool       = false,
    waiter_count: i32        = 0,
    total_bytes:  i64        = 0,
    completed:    bool       = false,
    aborted:      bool       = false,
}

// Single-flight coordinator for concurrent network transactions (Chromium & Pingora parity).
struct CacheWriters {
    flights: CacheWriterFlight[..16] = [],
    slots:   WriterSlot[..64]        = [],
}

// Registers or joins an in-flight network transaction for key.
// Returns (flight_idx, is_leader). Leader executes network fetch; joiner shares result.
fn start_writer_or_join(writers: CacheWriters&, key: const u8[:]) -> i64, bool {
    for &flight, idx in writers.flights {
        if flight.is_active && flight.key[..] == key {
            flight.waiter_count++;
            return idx, false;
        }
    }

    // Reuse any inactive slot without shifting existing flight indices
    for &flight, idx in writers.flights {
        if !flight.is_active {
            guard flight.key.try_set(key) else { return -1, false; }
            flight.is_active = true;
            flight.waiter_count = 0;
            flight.total_bytes = 0;
            flight.completed = false;
            flight.aborted = false;
            return idx, true;
        }
    }

    guard writers.flights.len < writers.flights.cap else { return -1, true; }

    var flight = CacheWriterFlight {
        is_active:    true,
        waiter_count: 0,
        total_bytes:  0,
        completed:    false,
        aborted:      false,
        ..
    };
    guard flight.key.try_set(key) else { return -1, false; }
    writers.flights.push(flight);
    return writers.flights.len - 1, true;
}

// Marks the in-flight writer transaction as successfully completed and frees its slot.
fn finish_writer(writers: CacheWriters&, flight_idx: i64) {
    guard flight_idx >= 0 && flight_idx < writers.flights.len else { return; }
    writers.flights[flight_idx].completed = true;
    writers.flights[flight_idx].is_active = false;
}

// Marks the in-flight writer transaction as aborted and frees its slot.
fn abort_writer(writers: CacheWriters&, flight_idx: i64) {
    guard flight_idx >= 0 && flight_idx < writers.flights.len else { return; }
    writers.flights[flight_idx].aborted = true;
    writers.flights[flight_idx].is_active = false;
}

// Acquires a cache stampede write lock for `hash` at `now_ms` with `age_timeout_ms` expiration.
// Preempts any expired `Waiting` lock (`now_ms - acquired_at_ms >= age_timeout_ms`) or `GiveUp` slot.
fn acquire_at(writers: CacheWriters&, hash: u64, now_ms: i64, age_timeout_ms: i64) -> bool {
    let eff_timeout = if age_timeout_ms > 0 { age_timeout_ms } else { 10000 };
    for &slot in writers.slots {
        if slot.key_hash == hash {
            return http_internal::try_acquire_matching_slot(slot, now_ms, eff_timeout);
        }
    }
    for &slot in writers.slots {
        if !slot.active {
            slot.key_hash = hash;
            slot.active = true;
            slot.acquired_at_ms = now_ms;
            slot.age_timeout_ms = eff_timeout;
            slot.status = CacheLockStatus.Waiting;
            slot.stale_writer = false;
            return true;
        }
    }
    return writers.slots.try_push(WriterSlot {
        key_hash:       hash,
        active:         true,
        acquired_at_ms: now_ms,
        age_timeout_ms: eff_timeout,
        status:         CacheLockStatus.Waiting,
        stale_writer:   false,
    });
}

// Acquires a cache stampede write lock for `hash` with default age timeout (10000 ms)
// and timestamp `now_ms = 0`. Call `acquire_at` in production so timeout preemption advances.
fn acquire(writers: CacheWriters&, hash: u64) -> bool {
    return writers.acquire_at(hash, 0, 10000);
}

// Releases a cache stampede write lock for `hash` and records terminal `status` (`Done`, `GiveUp`, etc.).
fn release_with_status(writers: CacheWriters&, hash: u64, status: CacheLockStatus) {
    for &slot in writers.slots {
        if slot.key_hash == hash {
            slot.active = false;
            slot.status = status;
            return;
        }
    }
}

// ---- http cache engine container -------------------------------------------

// HTTP cache coordinator with intrusive O(1) LRU list.
struct Cache {
    options:             CacheOptions      = CacheOptions { .. },
    entries:             CachedEntry[..16] = [],
    writers:             CacheWriters      = CacheWriters { .. },
    lru_head:            i32               = -1,
    lru_tail:            i32               = -1,
    total_hits:          i64               = 0,
    total_misses:        i64               = 0,
    total_revalidations: i64               = 0,
    total_stores:        i64               = 0,
    total_invalidations: i64               = 0,
}

// ---- lookup logic (rfc 9111 section 4) -------------------------------------

const EMPTY_REQUEST_CC: const CacheControl = CacheControl { .. };

// Builds conditional request headers (If-None-Match and If-Modified-Since) into `out_cond`.
fn build_revalidation_headers_into(entry: const CachedEntry&, out_cond: HeaderMap&) {
    if out_cond.entries.len > 0 || out_cond.raw_buf.len > 0 {
        out_cond.clear();
    }
    if entry.etag.valid {
        var etag_buf: u8[..160] = [];
        if entry.etag.is_weak { etag_buf.append("W/"); }
        etag_buf.push('"');
        etag_buf.append(entry.etag.tag[..]);
        etag_buf.push('"');
        out_cond.append_header("If-None-Match", etag_buf[..]);
    }
    let lm_slot = well_known_to_slot(WellKnownHeader.LastModified) & 63;
    if entry.headers.inline_slots[lm_slot] != 0xFF {
        let lm_raw = entry.headers.get_header("last-modified");
        if lm_raw.len > 0 {
            out_cond.append_header("If-Modified-Since", lm_raw);
        }
    }
}

// Builds conditional request headers (If-None-Match and If-Modified-Since) for revalidation.
fn build_revalidation_headers(entry: const CachedEntry&) -> HeaderMap {
    var cond = HeaderMap { .. };
    entry.build_revalidation_headers_into(cond);
    return cond;
}

inline fn request_has_cache_control_or_pragma(headers: const HeaderMap&) -> bool {
    guard headers.entries.len > 0 else { return false; }
    let cc_slot = well_known_to_slot(WellKnownHeader.CacheControl) & 63;
    if headers.inline_slots[cc_slot] != 0xFF { return true; }
    if headers.entries.len <= 8 {
        for &e in headers.entries {
            if e.name_hash == http_internal::HASH_HDR_PRAGMA &&
                entry_name(headers, e).eq_ascii_fold("pragma") {
                return true;
            }
        }
        return false;
    }
    return headers.has_header("pragma");
}

fn lookup_with_req_cc_into(
    cache:       Cache&,
    req:         const Request&,
    canon_url:   const u8[:],
    req_hash:    u32,
    req_cc:      const CacheControl&,
    is_get:      bool,
    cur_now_sec: i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    var meta = LookupMeta { .. };
    if req_cc.is_no_store() {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return meta;
    }

    let now_ms = http_internal::resolve_cache_now_ms(cur_now_sec, cur_mono_ns);
    let matched_idx = http_internal::find_matching_entry(cache.entries[..], canon_url, req_hash, req.headers, is_get);

    if matched_idx < 0 {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        if req_cc.is_only_if_cached() {
            meta.kind = LookupResultKind.Fail504;
            meta.status_code = rfc::STATUS_GATEWAY_TIMEOUT;
            return meta;
        }
        let _ = http_internal::acquire_lookup_writer(cache.writers, canon_url, req_hash, now_ms, false);
        return meta;
    }

    http_internal::lru_touch(cache, matched_idx);
    guard matched_idx >= 0 && matched_idx < cache.entries.len else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return meta;
    }
    let matched_entry .= cache.entries[matched_idx];
    meta = http_internal::evaluate_matched_cache_entry_into(
        matched_entry,
        cache.options,
        req,
        req_cc,
        matched_idx,
        cur_now_sec,
        cur_mono_ns,
        !is_get,
        out_resp,
        out_cond,
    );
    if meta.kind == LookupResultKind.Hit {
        if meta.revalidate_in_background {
            meta.revalidate_in_background = http_internal::acquire_lookup_writer(
                cache.writers, canon_url, req_hash, now_ms, true,
            );
        }
        cache.total_hits = goose_core::add_sat_i64(cache.total_hits, 1);
    } else if meta.kind == LookupResultKind.Revalidate {
        cache.total_revalidations = goose_core::add_sat_i64(cache.total_revalidations, 1);
        let _ = http_internal::acquire_lookup_writer(cache.writers, canon_url, req_hash, now_ms, false);
    } else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
    }
    return meta;
}

inline fn lookup_resolved_key_into(
    cache:       Cache&,
    req:         const Request&,
    canon_url:   const u8[:],
    req_hash:    u32,
    is_get:      bool,
    cur_now_sec: i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    if !request_has_cache_control_or_pragma(req.headers) {
        return lookup_with_req_cc_into(
            cache, req, canon_url, req_hash, EMPTY_REQUEST_CC, is_get, cur_now_sec, cur_mono_ns, out_resp, out_cond,
        );
    } else {
        let req_cc = parse_cache_control_headers(
            req.headers,
            CacheControlParseOptions { is_request: true, ignore_cargo_cult: cache.options.ignore_cargo_cult },
        );
        return lookup_with_req_cc_into(
            cache, req, canon_url, req_hash, req_cc, is_get, cur_now_sec, cur_mono_ns, out_resp, out_cond,
        );
    }
}

fn lookup_canonicalized_into(
    cache:       Cache&,
    req:         const Request&,
    is_get:      bool,
    cur_now_sec: i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    var canon_buf: u8[..2048] = [];
    guard http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf) else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return LookupMeta { .. };
    }
    let req_hash = http_internal::hash_fnv1a(canon_buf[..]);
    return lookup_resolved_key_into(
        cache, req, canon_buf[..], req_hash, is_get, cur_now_sec, cur_mono_ns, out_resp, out_cond,
    );
}

// Performs in-place cache lookup (RFC 9111 Section 4), populating `out_resp` on Hit or `out_cond` on Revalidate.
// Avoids ~92 KiB `LookupDecision` zeroing on every lookup.
fn lookup_into(
    cache:       Cache&,
    req:         const Request&,
    cur_now_sec: i64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
    cur_mono_ns: u64 = 0,
) -> LookupMeta {
    let is_get = req.method[..].eq_ascii_fold("GET");
    let is_head = !is_get && req.method[..].eq_ascii_fold("HEAD");
    guard (is_get || is_head) && !http_internal::is_fat_get_or_head_request(req) else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return LookupMeta { .. };
    }
    let req_hash, is_canon = http_internal::try_hash_canonical_cache_url(req.url[..], cache.options.shared);
    if is_canon {
        return lookup_resolved_key_into(
            cache, req, req.url[..], req_hash, is_get, cur_now_sec, cur_mono_ns, out_resp, out_cond,
        );
    } else {
        return lookup_canonicalized_into(cache, req, is_get, cur_now_sec, cur_mono_ns, out_resp, out_cond);
    }
}

// Performs cache lookup for an incoming request (RFC 9111 Section 4).
// Evaluates freshness, Vary matching, and returns Hit, Revalidate, Miss, or Fail504.
fn lookup(
    cache:       Cache&,
    req:         const Request&,
    cur_now_sec: i64,
    cur_mono_ns: u64 = 0,
) -> LookupDecision {
    var dec = LookupDecision { .. };
    let meta = cache.lookup_into(req, cur_now_sec, dec.cached_response, dec.conditional_headers, cur_mono_ns);
    dec.kind = meta.kind;
    dec.entry_idx = meta.entry_idx;
    dec.status_code = meta.status_code;
    dec.revalidate_in_background = meta.revalidate_in_background;
    return dec;
}

// ---- on_response helpers ---------------------------------------------------

// Handles 304 Not Modified response by merging fresh headers into cached entry.
fn freshen_cached_entry_304(
    cache:                Cache&,
    revalidate_entry_idx: i64,
    resp:                 const Response&,
    ts:                   const CacheTimestamps&,
    req_headers:          const HeaderMap& = HeaderMap { .. },
    expected_url:         const u8[:]      = "",
    method:               const u8[:]      = "",
) -> ResponseDecision {
    var dec = ResponseDecision { .. };
    guard revalidate_entry_idx >= 0 && revalidate_entry_idx < cache.entries.len else {
        dec.kind = ResponseDecisionKind.PassThrough;
        dec.response = copy(resp);
        return dec;
    }

    var entry = &cache.entries[revalidate_entry_idx];
    let hint_url = if expected_url.len > 0 { expected_url } else { resp.effective_url[..] };
    var should_detach = false;
    var out_resp = Response { .. };
    guard http_internal::freshen_304_entry_common(
        entry, cache.options, resp, ts, req_headers, hint_url, method, should_detach, out_resp,
    ) else {
        if should_detach {
            http_internal::lru_detach(cache, revalidate_entry_idx as i32);
        }
        dec.kind = ResponseDecisionKind.PassThrough;
        dec.entry_idx = -1;
        dec.response = copy(resp);
        return dec;
    }
    if should_detach {
        http_internal::lru_detach(cache, revalidate_entry_idx as i32);
    } else if entry.is_valid {
        http_internal::lru_touch(cache, revalidate_entry_idx);
    }
    dec.response = copy(out_resp);
    dec.kind = ResponseDecisionKind.FreshenAndReturn;
    dec.entry_idx = revalidate_entry_idx;
    return dec;
}

// ---- on_response handler (store, freshen 304, or passthrough) ---------------

// Coordinates post-network response caching, 304 revalidations, and unsafe invalidations (RFC 9111).
fn on_response(
    cache:                Cache&,
    req:                  const Request&,
    resp:                 const Response&,
    ts:                   const CacheTimestamps&,
    revalidate_entry_idx: i64 = -1,
) -> ResponseDecision {
    var dec = ResponseDecision { response: copy(resp), .. };
    var canon_buf: u8[..2048] = [];
    let has_canon = http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf);
    let writer_url = if has_canon { canon_buf[..] } else { req.url[..] };
    var writer_stored = false;
    defer http_internal::finalize_inflight_cache_writer(
        cache.writers,
        req.method[..],
        writer_url,
        writer_stored,
        resp.status_code,
    );

    let is_get = req.method[..].eq_ascii_fold("GET");
    let is_head = req.method[..].eq_ascii_fold("HEAD");
    if http_internal::is_unsafe_cache_method(req.method[..]) && resp.status_code >= 200 && resp.status_code < 400 {
        cache.check_invalidation(req, resp);
        dec.kind = ResponseDecisionKind.PassThrough;
        return dec;
    }

    if resp.status_code == 304 {
        dec = cache.freshen_cached_entry_304(
            revalidate_entry_idx, resp, ts, req.headers, writer_url, req.method[..],
        );
        writer_stored = dec.kind == ResponseDecisionKind.FreshenAndReturn;
        return dec;
    }

    if http_internal::try_serve_stale_on_gateway_error(
        cache.entries[..], cache.options, req, resp, ts, revalidate_entry_idx, dec,
    ) {
        writer_stored = true;
        return dec;
    }

    guard (is_get || is_head) && !http_internal::is_fat_get_or_head_request(req) && has_canon else {
        dec.kind = ResponseDecisionKind.PassThrough;
        return dec;
    }

    let req_cc = parse_cache_control_headers(
        req.headers,
        CacheControlParseOptions { is_request: true, ignore_cargo_cult: cache.options.ignore_cargo_cult },
    );
    let resp_headers = http_internal::response_headers_to_map(resp);
    let resp_cc = parse_targeted_cache_control_headers(
        resp_headers,
        http_internal::resolve_target_cache_name(cache.options),
        CacheControlParseOptions { is_request: false, ignore_cargo_cult: cache.options.ignore_cargo_cult },
    );

    guard req.method.len <= 16 &&
          http_internal::is_response_cacheable(cache.options, req_cc, req.headers, resp, resp_cc) else {
        dec.kind = ResponseDecisionKind.PassThrough;
        return dec;
    }

    writer_stored = http_internal::store_cacheable_response(
        cache, req, writer_url, resp, resp_headers, resp_cc, ts, is_head, dec,
    );
    return dec;
}

// ---- invalidation cascade (rfc 9111 section 4.4) ---------------------------

// Invalidates all cached entries whose URL matches target_url (exact or No-Vary-Search equivalent).
fn invalidate_matching_url(cache: Cache&, target_url: const u8[:]) -> i64 {
    var count: i64 = 0;
    let target_hash = http_internal::hash_fnv1a(target_url);
    for &entry, idx in cache.entries {
        if entry.is_valid {
            let exact = entry.url_hash == target_hash && entry.url[..] == target_url;
            let nvs_eq = entry.nvs.is_valid && are_urls_nvs_equivalent(entry.url[..], target_url, entry.nvs);
            if exact || nvs_eq {
                entry.is_valid = false;
                entry.security_zeroed = true;
                http_internal::lru_detach(cache, idx as i32);
                count += 1;
            }
        }
    }
    return count;
}

// Invalidates stored responses on unsafe method completion (POST, PUT, DELETE, PATCH).
// Invalidates the request URI and any same-origin Location and Content-Location URIs (RFC 9111 §4.4).
fn check_invalidation(cache: Cache&, req: const Request&, resp: const Response&) -> i64 {
    var canon_buf: u8[..2048] = [];
    let target_url = if http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf) {
        canon_buf[..]
    } else {
        req.url[..]
    };
    var count = cache.invalidate_matching_url(target_url);

    let parsed_base, base_is_rel, ok_base = http_internal::parse_cache_url_for_origin(target_url);
    guard ok_base else {
        cache.total_invalidations += count;
        return count;
    }
    let base_orig = url::origin(parsed_base);
    count += http_internal::invalidate_target_if_same_origin(
        cache, resp.header("Location"), parsed_base, base_orig, base_is_rel,
    );
    count += http_internal::invalidate_target_if_same_origin(
        cache, resp.header("Content-Location"), parsed_base, base_orig, base_is_rel,
    );

    // RFC 9875 §3: Cache-Group-Invalidation is scoped to the resolved origin (fail-closed otherwise).
    for &e in resp.headers.entries {
        guard resp.headers.entry_name(e).eq_ascii_fold("cache-group-invalidation") else { continue; }
        var group_tags: CacheGroupTag[..32] = [];
        if parse_cache_group_list(resp.headers.entry_value(e), group_tags) {
            for &tag in group_tags {
                count += cache.invalidate_group(tag.name[..], target_url);
            }
        }
    }

    cache.total_invalidations += count;
    return count;
}

// ---- scalable data-stack http cache (root struct) --------------------------

// Dynamically sized HTTP cache engine on Goose's data stack for CDN and edge deployments.
root struct ScalableCache {
    options:             CacheOptions     = CacheOptions { .. },
    writers:             CacheWriters     = CacheWriters { .. },
    max_entries:         i64              = 64,
    max_body_cap:        i64              = DEFAULT_CACHE_MAX_BODY_BYTES,
    lru_head:            i32              = -1,
    lru_tail:            i32              = -1,
    total_hits:          i64              = 0,
    total_misses:        i64              = 0,
    total_revalidations: i64              = 0,
    total_stores:        i64              = 0,
    total_invalidations: i64              = 0,
    entries:             CachedEntry[>..] = [],
}

// Initializes a `ScalableHttpCache` with dynamic entry capacity and body cap.
fn init_scalable_cache(
    cache:        ScalableCache&,
    max_entries:  i64,
    max_body_cap: i64 = DEFAULT_CACHE_MAX_BODY_BYTES,
) {
    let eff_max = if max_entries > 0 { max_entries } else { 64 };
    let eff_body = if max_body_cap > 0 {
        min(max_body_cap, DEFAULT_CACHE_MAX_BODY_BYTES)
    } else {
        DEFAULT_CACHE_MAX_BODY_BYTES
    };
    cache.max_entries = eff_max;
    cache.max_body_cap = eff_body;
    cache.options.max_entry_size = eff_body;
    cache.entries.clear();
    cache.writers = CacheWriters { .. };
    cache.lru_head = -1;
    cache.lru_tail = -1;
    cache.total_hits = 0;
    cache.total_misses = 0;
    cache.total_revalidations = 0;
    cache.total_stores = 0;
    cache.total_invalidations = 0;
}

fn lookup_scalable_with_req_cc_into(
    cache:       ScalableCache&,
    req:         const Request&,
    canon_url:   const u8[:],
    req_hash:    u32,
    req_cc:      const CacheControl&,
    is_get:      bool,
    now_sec:     i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    var meta = LookupMeta { .. };
    if req_cc.is_no_store() {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return meta;
    }

    let now_ms = http_internal::resolve_cache_now_ms(now_sec, cur_mono_ns);
    let matched_idx = http_internal::find_matching_entry(cache.entries[..], canon_url, req_hash, req.headers, is_get);
    if matched_idx < 0 {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        if req_cc.is_only_if_cached() {
            meta.kind = LookupResultKind.Fail504;
            meta.status_code = rfc::STATUS_GATEWAY_TIMEOUT;
            return meta;
        }
        let _ = http_internal::acquire_lookup_writer(cache.writers, canon_url, req_hash, now_ms, false);
        return meta;
    }

    http_internal::touch_scalable_lru(cache, matched_idx as i32);
    guard matched_idx >= 0 && matched_idx < cache.entries.len else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return meta;
    }
    let matched_entry .= cache.entries[matched_idx];
    meta = http_internal::evaluate_matched_cache_entry_into(
        matched_entry,
        cache.options,
        req,
        req_cc,
        matched_idx,
        now_sec,
        cur_mono_ns,
        !is_get,
        out_resp,
        out_cond,
    );
    if meta.kind == LookupResultKind.Hit {
        if meta.revalidate_in_background {
            meta.revalidate_in_background = http_internal::acquire_lookup_writer(
                cache.writers, canon_url, req_hash, now_ms, true,
            );
        }
        cache.total_hits = goose_core::add_sat_i64(cache.total_hits, 1);
    } else if meta.kind == LookupResultKind.Revalidate {
        cache.total_revalidations = goose_core::add_sat_i64(cache.total_revalidations, 1);
        let _ = http_internal::acquire_lookup_writer(cache.writers, canon_url, req_hash, now_ms, false);
    } else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
    }
    return meta;
}

inline fn lookup_scalable_resolved_key_into(
    cache:       ScalableCache&,
    req:         const Request&,
    canon_url:   const u8[:],
    req_hash:    u32,
    is_get:      bool,
    now_sec:     i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    if !request_has_cache_control_or_pragma(req.headers) {
        return lookup_scalable_with_req_cc_into(
            cache, req, canon_url, req_hash, EMPTY_REQUEST_CC, is_get, now_sec, cur_mono_ns, out_resp, out_cond,
        );
    } else {
        let req_cc = parse_cache_control_headers(
            req.headers,
            CacheControlParseOptions { is_request: true, ignore_cargo_cult: cache.options.ignore_cargo_cult },
        );
        return lookup_scalable_with_req_cc_into(
            cache, req, canon_url, req_hash, req_cc, is_get, now_sec, cur_mono_ns, out_resp, out_cond,
        );
    }
}

fn lookup_scalable_canonicalized_into(
    cache:       ScalableCache&,
    req:         const Request&,
    is_get:      bool,
    now_sec:     i64,
    cur_mono_ns: u64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
) -> LookupMeta {
    var canon_buf: u8[..2048] = [];
    guard http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf) else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return LookupMeta { .. };
    }
    let req_hash = http_internal::hash_fnv1a(canon_buf[..]);
    return lookup_scalable_resolved_key_into(
        cache, req, canon_buf[..], req_hash, is_get, now_sec, cur_mono_ns, out_resp, out_cond,
    );
}

// Performs in-place RFC 9111 cache lookup on `ScalableCache`, avoiding ~92 KiB zeroing.
fn lookup_into(
    cache:       ScalableCache&,
    req:         const Request&,
    now_sec:     i64,
    out_resp:    Response&,
    out_cond:    HeaderMap&,
    cur_mono_ns: u64 = 0,
) -> LookupMeta {
    let is_get = req.method[..].eq_ascii_fold("GET");
    let is_head = !is_get && req.method[..].eq_ascii_fold("HEAD");
    guard (is_get || is_head) && !http_internal::is_fat_get_or_head_request(req) else {
        cache.total_misses = goose_core::add_sat_i64(cache.total_misses, 1);
        return LookupMeta { .. };
    }
    let req_hash, is_canon = http_internal::try_hash_canonical_cache_url(req.url[..], cache.options.shared);
    if is_canon {
        return lookup_scalable_resolved_key_into(
            cache, req, req.url[..], req_hash, is_get, now_sec, cur_mono_ns, out_resp, out_cond,
        );
    } else {
        return lookup_scalable_canonicalized_into(cache, req, is_get, now_sec, cur_mono_ns, out_resp, out_cond);
    }
}

// Performs RFC 9111 cache lookup on `ScalableHttpCache` (compatible with `stage_client_cache_lookup<Cache>`).
fn lookup(
    cache:       ScalableCache&,
    req:         const Request&,
    now_sec:     i64,
    cur_mono_ns: u64 = 0,
) -> LookupDecision {
    var dec = LookupDecision { .. };
    let meta = cache.lookup_into(req, now_sec, dec.cached_response, dec.conditional_headers, cur_mono_ns);
    dec.kind = meta.kind;
    dec.entry_idx = meta.entry_idx;
    dec.status_code = meta.status_code;
    dec.revalidate_in_background = meta.revalidate_in_background;
    return dec;
}

// Stores a cacheable HTTP response in `ScalableHttpCache` with O(1) LRU eviction at `max_entries`.
fn store_response(
    cache:   ScalableCache&,
    req:     const Request&,
    resp:    const Response&,
    now_sec: i64,
) -> bool {
    var canon_buf: u8[..2048] = [];
    guard http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf) else { return false; }
    let ts = CacheTimestamps {
        request_sec:  now_sec,
        response_sec: now_sec,
        now_sec:      now_sec,
        ..
    };
    var dec = ResponseDecision { response: copy(resp), .. };
    return http_internal::store_scalable_response_with_ts(cache, req, canon_buf[..], resp, ts, dec);
}

// Coordinates post-network response caching on `ScalableHttpCache` (compatible with `stage_client_cache_store<Cache>`).
fn on_response(
    cache:                ScalableCache&,
    req:                  const Request&,
    resp:                 const Response&,
    ts:                   const CacheTimestamps&,
    revalidate_entry_idx: i64 = -1,
) -> ResponseDecision {
    var dec = ResponseDecision { response: copy(resp), .. };
    if cache.max_entries <= 0 || cache.max_body_cap <= 0 {
        init_scalable_cache(cache, cache.max_entries, cache.max_body_cap);
    }
    var canon_buf: u8[..2048] = [];
    let has_canon = http_internal::canonicalize_cache_key_for_request(cache.options, req, canon_buf);
    let writer_url = if has_canon { canon_buf[..] } else { req.url[..] };
    var writer_stored = false;
    defer http_internal::finalize_inflight_cache_writer(
        cache.writers,
        req.method[..],
        writer_url,
        writer_stored,
        resp.status_code,
    );

    if http_internal::is_unsafe_cache_method(req.method[..]) && resp.status_code >= 200 && resp.status_code < 400 {
        cache.total_invalidations += http_internal::invalidate_scalable_on_unsafe(cache, req, resp);
        dec.kind = ResponseDecisionKind.PassThrough;
        return dec;
    }
    if resp.status_code == 304 {
        writer_stored = http_internal::freshen_scalable_304_entry(cache, req, resp, ts, revalidate_entry_idx, dec);
        return dec;
    }
    if http_internal::try_serve_stale_on_gateway_error(
        cache.entries[..], cache.options, req, resp, ts, revalidate_entry_idx, dec,
    ) {
        writer_stored = true;
        return dec;
    }
    guard has_canon else {
        dec.kind = ResponseDecisionKind.PassThrough;
        return dec;
    }
    writer_stored = http_internal::store_scalable_response_with_ts(cache, req, canon_buf[..], resp, ts, dec);
    return dec;
}
