// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/cache/store_internal.goose).
// === Cache Store Internal Helpers (http/cache/store_internal.goose) ===
//
//   Cache and ScalableCache mutation helpers (wing_http_internal):
//     writer lock acquisition, cacheability checks, 304 freshening,
//     stale-if-error fallback, upsert, and unsafe-method invalidation
//
// Usage:
//   let ok = http_internal::is_response_cacheable(opts, req_cc, req.headers, resp, rcc);
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.cache.cache_control;
import http.cache.cache_groups;
import http.cache.engine;
import http.cache.freshness;
import http.cache.validators;
import http.cache.internal;
import http.headers;
import http.novarysearch;
import http.request;
import http.response;
import http.status_diagnostics;
import http.targeted_cache;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

const MAX_CACHE_I64_U64: u64 = 0x7FFFFFFFFFFFFFFF;

// RFC 9111 Section 4.4: Invalidating Stored Responses - Invalidates on all non-safe request methods.
inline fn is_unsafe_cache_method(m: const u8[:]) -> bool {
    return m.len > 0 && !rfc::is_safe_http_method(m);
}

inline fn resolve_cache_now_ms(cur_now_sec: i64, cur_mono_ns: u64) -> i64 {
    if cur_mono_ns > 0 {
        let ms_u = cur_mono_ns / 1000000;
        return min(ms_u, MAX_CACHE_I64_U64) as i64;
    }
    guard cur_now_sec > 0 else { return 0; }
    let ms_u = goose_core::mul_sat_u64(cur_now_sec as u64, 1000);
    return min(ms_u, MAX_CACHE_I64_U64) as i64;
}

inline fn acquire_lookup_writer(
    writers:     http::CacheWriters&,
    canon_url:   const u8[:],
    req_hash:    u32,
    now_ms:      i64,
    leader_only: bool,
) -> bool {
    let _, is_leader = writers.start_writer_or_join(canon_url);
    if leader_only && !is_leader {
        return false;
    }
    return writers.acquire_at(req_hash, now_ms, 10000);
}

inline fn apply_304_timestamps(dst: http::CacheTimestamps&, ts: const http::CacheTimestamps&) {
    dst.request_sec = ts.request_sec;
    dst.request_mono_ns = ts.request_mono_ns;
    dst.response_sec = ts.response_sec;
    dst.response_mono_ns = ts.response_mono_ns;
    dst.now_sec = ts.response_sec;
    if ts.has_monotonic {
        dst.now_mono_ns = ts.response_mono_ns;
        dst.has_monotonic = true;
    } else {
        dst.now_mono_ns = 0;
        dst.has_monotonic = false;
    }
}

inline fn attach_cache_status_header(
    options: const http::CacheOptions&,
    cs_in:   const http::CacheStatusEntry&,
    resp:    http::Response&,
) {
    var cs = copy(cs_in);
    let cname = if options.target_name.len > 0 { options.target_name[..] } else { "GooseCache" };
    let _ = cs.cache_name.try_set(cname);
    var cs_buf: u8[..256] = [];
    if http::format_cache_status(cs, cs_buf) {
        resp.set_header("Cache-Status", cs_buf[..]);
    }
}

fn cached_last_modified_unix(entry: const http::CachedEntry&) -> i64, bool {
    let lm_raw = entry.headers.get_header("last-modified");
    guard lm_raw.len > 0 else { return 0, false; }
    if entry.last_modified_sec > 0 {
        return entry.last_modified_sec, true;
    }
    let d_val, ok_d = core::parse_http_date(lm_raw);
    guard ok_d else { return 0, false; }
    return core::unix(d_val), true;
}

inline fn match_if_match_header(req_headers: const http::HeaderMap&, entry: const http::CachedEntry&) -> bool {
    var im_buf: u8[..2048] = [];
    guard http::get_combined(req_headers, "if-match", im_buf, 2048) else { return false; }
    let im = im_buf[..].trim_lws();
    if im == "*" {
        return entry.status_code != rfc::STATUS_NOT_FOUND && entry.status_code != rfc::STATUS_GONE;
    }
    return http::match_if_match(im, entry.etag);
}

inline fn match_if_none_match_header(req_headers: const http::HeaderMap&, entry: const http::CachedEntry&) -> bool {
    var inm_buf: u8[..2048] = [];
    guard http::get_combined(req_headers, "if-none-match", inm_buf, 2048) else { return false; }
    let inm = inm_buf[..].trim_lws();
    if inm == "*" {
        return entry.status_code != rfc::STATUS_NOT_FOUND && entry.status_code != rfc::STATUS_GONE;
    }
    return http::match_if_none_match(inm, entry.etag);
}

// RFC 9110 Section 13.2.2: Precedence - Evaluates client conditional headers on cache HIT (304, 412, or 0).
fn evaluate_client_conditional_headers(
    entry: const http::CachedEntry&,
    req:   const http::Request&,
) -> i32 {
    if req.headers.has_header("if-match") {
        guard match_if_match_header(req.headers, entry) else {
            return rfc::STATUS_PRECONDITION_FAILED;
        }
    } else if req.headers.has_header("if-unmodified-since") {
        let ius_dt, ok_ius = core::parse_http_date(req.headers.get_header("if-unmodified-since"));
        let lm_sec, has_lm = cached_last_modified_unix(entry);
        if ok_ius && has_lm && lm_sec > core::unix(ius_dt) {
            return rfc::STATUS_PRECONDITION_FAILED;
        }
    }
    if req.headers.has_header("if-none-match") {
        if match_if_none_match_header(req.headers, entry) {
            return rfc::STATUS_NOT_MODIFIED;
        }
        return 0;
    }
    if req.headers.has_header("if-modified-since") {
        let ims_dt, ok_ims = core::parse_http_date(req.headers.get_header("if-modified-since"));
        let lm_sec, has_lm = cached_last_modified_unix(entry);
        if ok_ims && has_lm && lm_sec <= core::unix(ims_dt) {
            return rfc::STATUS_NOT_MODIFIED;
        }
    }
    return 0;
}

inline fn apply_hit_preconditions_and_range(
    matched_entry: const http::CachedEntry&,
    req:           const http::Request&,
    out_resp:      http::Response&,
) {
    let cond_status = evaluate_client_conditional_headers(matched_entry, req);
    if cond_status == rfc::STATUS_PRECONDITION_FAILED {
        out_resp.status_code = rfc::STATUS_PRECONDITION_FAILED;
        out_resp.body.clear();
        out_resp.set_header("Content-Length", "0");
        let _ = out_resp.remove_header("Content-Range");
        return;
    }
    if cond_status == rfc::STATUS_NOT_MODIFIED {
        out_resp.status_code = rfc::STATUS_NOT_MODIFIED;
        out_resp.body.clear();
        return;
    }
    apply_cached_range_if_requested(matched_entry, req, out_resp);
    if req.method[..].eq_ascii_fold("HEAD") {
        out_resp.body.clear();
        let _ = out_resp.final_method.try_set(req.method[..]);
    }
}

fn evaluate_matched_cache_entry(
    matched_entry: const http::CachedEntry&,
    options:       const http::CacheOptions&,
    req:           const http::Request&,
    req_cc:        const http::CacheControl&,
    matched_idx:   i64,
    cur_now_sec:   i64,
    cur_mono_ns:   u64,
) -> http::LookupDecision {
    var dec = http::LookupDecision { .. };
    var ts = matched_entry.timestamps;
    ts.now_sec = cur_now_sec;
    if ts.has_monotonic && cur_mono_ns > 0 {
        ts.now_mono_ns = cur_mono_ns;
    } else {
        advance_monotonic_for_age(ts, cur_now_sec, matched_entry.timestamps.now_sec);
    }

    let metrics = http::evaluate_freshness(
        matched_entry.cc,
        req_cc,
        matched_entry.headers,
        ts,
        http::FreshnessPolicy { shared: options.shared, security_zeroed: matched_entry.security_zeroed },
        options.heuristic_fraction,
        options.immutable_min_ttl_sec,
    );

    let can_serve = (metrics.is_fresh || metrics.stale_allowed) && !metrics.requires_revalidation;
    if can_serve && entry_to_response(matched_entry, cur_now_sec, dec.cached_response) {
        apply_hit_preconditions_and_range(matched_entry, req, dec.cached_response);
        dec.kind = http::LookupResultKind.Hit;
        dec.entry_idx = matched_idx;
        dec.status_code = dec.cached_response.status_code;
        dec.revalidate_in_background = metrics.stale_while_revalidate_allowed;
        let cs_entry = http::CacheStatusEntry {
            hit: true,
            ttl: max(0, goose_core::sub_sat_i64(metrics.freshness_lifetime_sec, metrics.current_age_sec)),
            ..
        };
        attach_cache_status_header(options, cs_entry, dec.cached_response);
        return dec;
    }
    if can_serve {
        dec.cached_response = http::Response { .. };
        if req_cc.is_only_if_cached() {
            dec.kind = http::LookupResultKind.Fail504;
            dec.status_code = rfc::STATUS_GATEWAY_TIMEOUT;
            return dec;
        }
        dec.kind = http::LookupResultKind.Miss;
        return dec;
    }

    if req_cc.is_only_if_cached() {
        dec.kind = http::LookupResultKind.Fail504;
        dec.status_code = rfc::STATUS_GATEWAY_TIMEOUT;
        return dec;
    }

    dec.kind = http::LookupResultKind.Revalidate;
    dec.entry_idx = matched_idx;
    dec.conditional_headers = matched_entry.build_revalidation_headers();
    return dec;
}

fn refresh_entry_vary_and_nvs(
    entry:       http::CachedEntry&,
    src_headers: const http::HeaderMap&,
    req_headers: const http::HeaderMap&,
) -> bool {
    if src_headers.has_header("vary") {
        var vary_combined: u8[..512] = [];
        guard http::get_combined(src_headers, "vary", vary_combined, 512) else { return false; }
        entry.vary = http::record_vary_snapshot(vary_combined[..], req_headers);
        guard !entry.vary.has_star && entry.vary.valid else { return false; }
    }
    if src_headers.has_header("no-vary-search") {
        var nvs_combined: u8[..512] = [];
        if http::get_combined(src_headers, "no-vary-search", nvs_combined, 512) {
            let parsed_nvs, ok_nvs = http::parse_no_vary_search(nvs_combined[..]);
            entry.nvs = if ok_nvs { parsed_nvs } else { http::NoVarySearch { .. } };
        } else {
            entry.nvs = http::NoVarySearch { .. };
        }
    }
    return true;
}

fn has_explicit_cacheability(
    options: const http::CacheOptions&,
    resp:    const http::Response&,
    resp_cc: const http::CacheControl&,
) -> bool {
    return http::has_max_age(resp_cc) ||
        (options.shared && http::has_s_maxage(resp_cc)) ||
        (!options.shared && http::is_private(resp_cc)) ||
        http::is_public(resp_cc) || resp.header("Expires").len > 0;
}

fn is_shared_cache_permitted(
    options:     const http::CacheOptions&,
    req_headers: const http::HeaderMap&,
    resp:        const http::Response&,
    resp_cc:     const http::CacheControl&,
) -> bool {
    guard options.shared else { return true; }
    let priv_blocked = resp_cc.is_private() &&
        (resp_cc.private_overflow || resp_cc.private_fields.len == 0) &&
        !options.cache_private;
    if priv_blocked { return false; }
    let has_set_cookie = has_nonempty_header_entry(resp.headers, "set-cookie") ||
        has_nonempty_header_entry(resp.headers, "set-cookie2");
    if has_set_cookie && !resp_cc.is_public() && !options.cache_set_cookie {
        return false;
    }
    if request_has_authorization(req_headers) {
        return resp_cc.is_public() || resp_cc.is_must_revalidate() || resp_cc.has_s_maxage();
    }
    return true;
}

// Evaluates whether a network response is permissible for storage under RFC 9111 rules.
fn is_response_cacheable(
    options:     const http::CacheOptions&,
    req_cc:      const http::CacheControl&,
    req_headers: const http::HeaderMap&,
    resp:        const http::Response&,
    resp_cc:     const http::CacheControl&,
) -> bool {
    if resp.status_code == 206 || resp.status_code == 304 || req_cc.is_no_store() { return false; }
    // RFC 9111 Section 5.2.2.3: must-understand - Overrides response no-store when status caching semantics are implemented
    if resp_cc.is_must_understand() {
        if !rfc::is_heuristically_cacheable_status(resp.status_code) { return false; }
    } else if resp_cc.is_no_store() {
        return false;
    }

    // RFC 9111 Section 3: Storing Responses in Caches - Non-default status codes require explicit freshness or cacheability directive
    if !rfc::is_heuristically_cacheable_status(resp.status_code) && !has_explicit_cacheability(options, resp, resp_cc) {
        return false;
    }
    guard is_shared_cache_permitted(options, req_headers, resp, resp_cc) else { return false; }
    guard resp.body.len <= http::DEFAULT_CACHE_MAX_BODY_BYTES else { return false; }
    return resp.body.len <= options.max_entry_size;
}

fn entry_matches_cache_slot(
    existing:    const http::CachedEntry&,
    entry:       const http::CachedEntry&,
    req_headers: const http::HeaderMap&,
) -> bool {
    guard existing.is_valid else { return false; }
    let exact_match = existing.url_hash == entry.url_hash && existing.url[..] == entry.url[..];
    let nvs_match = http::are_urls_nvs_equivalent(existing.url[..], entry.url[..], existing.nvs) ||
        http::are_urls_nvs_equivalent(existing.url[..], entry.url[..], entry.nvs);
    return (exact_match || nvs_match) && existing.vary.matches_vary(req_headers);
}

// Stores or updates a cached entry using O(1) LRU insertion and eviction.
fn upsert_cache_entry(
    cache:       http::Cache&,
    entry:       const http::CachedEntry&,
    req_headers: const http::HeaderMap&,
) -> i64 {
    for &existing, idx in cache.entries {
        guard entry_matches_cache_slot(existing, entry, req_headers) else { continue; }
        if !existing.head_only && entry.head_only {
            lru_touch(cache, idx);
            return idx;
        }
        lru_detach(cache, idx as i32);
        existing = entry;
        lru_push_front(cache, idx as i32);
        return idx;
    }

    // Reuse any invalidated slot before expanding or evicting live entries
    for &slot, idx in cache.entries {
        if !slot.is_valid {
            // Defense(lru-detach-before-reuse): Detach only when linked because lru_detach
            // overwrites lru_head/lru_tail when both prev_lru and next_lru are -1.
            let slot_i32 = idx as i32;
            if slot.prev_lru >= 0 || slot.next_lru >= 0 ||
               cache.lru_head == slot_i32 || cache.lru_tail == slot_i32 {
                lru_detach(cache, slot_i32);
            }
            slot = entry;
            lru_push_front(cache, slot_i32);
            return idx;
        }
    }

    if cache.entries.try_push(entry) {
        let new_idx = goose_core::sub_sat_i64(cache.entries.len, 1) as i32;
        lru_push_front(cache, new_idx);
        return new_idx;
    }

    // Evict LRU tail in O(1) without shifting any elements
    let victim_idx = cache.lru_tail;
    guard victim_idx >= 0 && victim_idx < cache.entries.len else { return -1; }
    lru_detach(cache, victim_idx);
    cache.entries[victim_idx as i64] = entry;
    lru_push_front(cache, victim_idx);
    return victim_idx;
}

// Evaluates RFC 5861 Section 4 stale-if-error fallback on 5xx gateway/origin errors (500, 502, 503, 504).
fn try_serve_stale_on_gateway_error(
    entries:              const http::CachedEntry[:],
    options:              const http::CacheOptions&,
    req:                  const http::Request&,
    resp:                 const http::Response&,
    ts:                   const http::CacheTimestamps&,
    revalidate_entry_idx: i64,
    dec:                  http::ResponseDecision&,
) -> bool {
    let is_gateway_error = resp.status_code == 500 || (resp.status_code >= 502 && resp.status_code <= 504);
    guard is_gateway_error && revalidate_entry_idx >= 0 && revalidate_entry_idx < entries.len else {
        return false;
    }
    let entry = entries[revalidate_entry_idx];
    var canon_buf: u8[..2048] = [];
    let canon_url = if canonicalize_cache_key_for_request(options, req, canon_buf) {
        canon_buf[..]
    } else {
        req.url[..]
    };
    guard matches_revalidated_entry(entry, req.headers, canon_url, req.method[..]) else {
        return false;
    }

    let req_cc = http::parse_cache_control_headers(
        req.headers,
        http::CacheControlParseOptions { is_request: true, ignore_cargo_cult: options.ignore_cargo_cult },
    );
    let age_hdr = http::parse_age_header(http::get_header(entry.headers, "age"));

    var eval_ts = entry.timestamps;
    eval_ts.now_sec = ts.response_sec;
    if ts.has_monotonic {
        eval_ts.now_mono_ns = ts.response_mono_ns;
        eval_ts.has_monotonic = true;
    } else {
        eval_ts.has_monotonic = false;
        eval_ts.now_mono_ns = 0;
    }

    let date_raw = http::get_header(entry.headers, "date");
    var date_sec = entry.timestamps.response_sec;
    if date_raw.len > 0 {
        let d, ok_d = core::parse_http_date(date_raw);
        if ok_d { date_sec = core::unix(d); }
    }
    let apparent = http::compute_apparent_age(entry.timestamps.response_sec, date_sec);
    let cur_age = http::compute_current_age(apparent, age_hdr, eval_ts);
    let lifetime = http::compute_freshness_lifetime(
        entry.cc, entry.headers, eval_ts, options.shared,
        options.heuristic_fraction, options.immutable_min_ttl_sec,
    );
    let can_stale_err = evaluate_stale_if_error(
        entry.cc,
        req_cc,
        cur_age,
        lifetime,
        http::FreshnessPolicy { shared: options.shared, security_zeroed: entry.security_zeroed },
    );
    guard can_stale_err else { return false; }
    guard entry_to_response(entry, ts.response_sec, dec.response) else {
        dec.response = copy(resp);
        return false;
    }
    if req.method[..].eq_ascii_fold("HEAD") {
        dec.response.body.clear();
        let _ = dec.response.final_method.try_set(req.method[..]);
    }
    var cs_sie = http::CacheStatusEntry {
        hit:        true,
        fwd_status: resp.status_code,
        ..
    };
    let _ = cs_sie.fwd.try_set("stale");
    attach_cache_status_header(options, cs_sie, dec.response);
    dec.kind = http::ResponseDecisionKind.FreshenAndReturn;
    dec.entry_idx = revalidate_entry_idx;
    return true;
}

// Validates Vary/No-Vary-Search metadata, sanitizes headers, and stores a cacheable GET/HEAD response.
fn store_cacheable_response(
    cache:        http::Cache&,
    req:          const http::Request&,
    canon_url:    const u8[:],
    resp:         const http::Response&,
    resp_headers: const http::HeaderMap&,
    resp_cc:      const http::CacheControl&,
    ts:           const http::CacheTimestamps&,
    is_head:      bool,
    dec:          http::ResponseDecision&,
) -> bool {
    var entry = http::CachedEntry {
        url_hash:        hash_fnv1a(canon_url),
        status_code:     resp.status_code,
        cc:              resp_cc,
        timestamps:      ts,
        head_only:       is_head,
        security_zeroed: false,
        is_valid:        true,
        ..
    };
    guard refresh_entry_vary_and_nvs(entry, resp_headers, req.headers) else {
        dec.kind = http::ResponseDecisionKind.PassThrough;
        return false;
    }
    resp_headers.sanitize_for_storage(entry.headers, cache.options.shared, resp_cc);
    populate_entry_validators(entry);
    guard entry.url.try_set(canon_url) &&
          entry.method.try_set(req.method[..]) &&
          entry.body.try_set(resp.body[..]) else {
        dec.kind = http::ResponseDecisionKind.PassThrough;
        return false;
    }

    let store_idx = upsert_cache_entry(cache, entry, req.headers);
    cache.total_stores = goose_core::add_sat_i64(cache.total_stores, 1);
    var cs_store = http::CacheStatusEntry {
        stored:     true,
        fwd_status: resp.status_code,
        ..
    };
    let _ = cs_store.fwd.try_set("uri-miss");
    attach_cache_status_header(cache.options, cs_store, dec.response);
    dec.kind = http::ResponseDecisionKind.StoreAndReturn;
    dec.entry_idx = store_idx;
    return true;
}

// Invalidates a target header URL (Location or Content-Location) if valid and same-origin.
fn invalidate_target_if_same_origin(
    cache:       http::Cache&,
    header_raw:  const u8[:],
    base_url:    const url::Url&,
    base_orig:   const url::Origin&,
    base_is_rel: bool = false,
) -> i64 {
    var inv_key: u8[..2048] = [];
    guard resolve_same_origin_invalidation_key(header_raw, base_url, base_orig, base_is_rel, inv_key) else {
        return 0;
    }
    return cache.invalidate_matching_url(inv_key[..]);
}

// Detaches entry at `idx` from `ScalableHttpCache` intrusive O(1) LRU list in-place.
fn detach_scalable_lru(cache: http::ScalableCache&, idx: i32) {
    guard idx >= 0 && idx < cache.entries.len else { return; }
    let node .= cache.entries[idx as i64];
    let p = node.prev_lru;
    let n = node.next_lru;
    if p >= 0 && p < cache.entries.len {
        cache.entries[p as i64].next_lru = n;
    } else if cache.lru_head == idx {
        cache.lru_head = n;
    }
    if n >= 0 && n < cache.entries.len {
        cache.entries[n as i64].prev_lru = p;
    } else if cache.lru_tail == idx {
        cache.lru_tail = p;
    }
    node.prev_lru = -1;
    node.next_lru = -1;
}

// Attaches entry at `idx` to the MRU head of `ScalableHttpCache` intrusive O(1) LRU list.
fn attach_scalable_lru_head(cache: http::ScalableCache&, idx: i32) {
    guard idx >= 0 && idx < cache.entries.len else { return; }
    let head = cache.lru_head;
    let node .= cache.entries[idx as i64];
    node.next_lru = head;
    node.prev_lru = -1;
    if head >= 0 && head < cache.entries.len {
        cache.entries[head as i64].prev_lru = idx;
    } else {
        cache.lru_tail = idx;
    }
    cache.lru_head = idx;
}

// Promotes accessed entry at `idx` to the MRU head of `ScalableHttpCache` in O(1).
fn touch_scalable_lru(cache: http::ScalableCache&, idx: i32) {
    guard idx >= 0 && idx < cache.entries.len else { return; }
    if cache.lru_head == idx {
        return;
    }
    detach_scalable_lru(cache, idx);
    attach_scalable_lru_head(cache, idx);
}

fn try_update_existing_scalable_entry(
    cache:       http::ScalableCache&,
    entry:       const http::CachedEntry&,
    req_headers: const http::HeaderMap&,
) -> i64 {
    for i in cache.entries.len {
        guard i >= 0 && i < cache.entries.len else { break; }
        let existing .= cache.entries[i];
        guard existing.is_valid else { continue; }
        let exact_match = existing.url_hash == entry.url_hash && existing.url[..] == entry.url[..];
        let nvs_match = http::are_urls_nvs_equivalent(existing.url[..], entry.url[..], existing.nvs) ||
            http::are_urls_nvs_equivalent(existing.url[..], entry.url[..], entry.nvs);
        if (exact_match || nvs_match) && existing.vary.matches_vary(req_headers) {
            if !existing.head_only && entry.head_only {
                touch_scalable_lru(cache, i as i32);
                return i;
            }
            detach_scalable_lru(cache, i as i32);
            existing = copy(entry);
            attach_scalable_lru_head(cache, i as i32);
            return i;
        }
    }
    return -1;
}

fn upsert_scalable_cache_entry(
    cache:       http::ScalableCache&,
    entry:       const http::CachedEntry&,
    req_headers: const http::HeaderMap&,
) -> i64 {
    let updated_idx = try_update_existing_scalable_entry(cache, entry, req_headers);
    if updated_idx >= 0 {
        return updated_idx;
    }
    for i in cache.entries.len {
        guard i >= 0 && i < cache.entries.len else { break; }
        let slot .= cache.entries[i];
        if !slot.is_valid {
            detach_scalable_lru(cache, i as i32);
            slot = copy(entry);
            attach_scalable_lru_head(cache, i as i32);
            return i;
        }
    }
    let eff_max = if cache.max_entries > 0 { cache.max_entries } else { 64 };
    if cache.entries.len < eff_max {
        let new_idx = cache.entries.len as i32;
        cache.entries.push(copy(entry));
        attach_scalable_lru_head(cache, new_idx);
        return new_idx;
    }
    let victim_idx = cache.lru_tail;
    guard victim_idx >= 0 && victim_idx < cache.entries.len else { return -1; }
    detach_scalable_lru(cache, victim_idx);
    let victim .= cache.entries[victim_idx as i64];
    victim = copy(entry);
    attach_scalable_lru_head(cache, victim_idx);
    return victim_idx;
}

fn populate_entry_validators(entry: http::CachedEntry&) {
    let etag_raw = entry.headers.get_header("etag");
    if etag_raw.len > 0 {
        entry.etag = http::parse_etag(etag_raw);
    } else {
        entry.etag = http::EntityTag { .. };
    }
    let lm_raw = entry.headers.get_header("last-modified");
    entry.last_modified_sec = 0;
    if lm_raw.len > 0 {
        let d_val, ok_d = core::parse_http_date(lm_raw);
        if ok_d { entry.last_modified_sec = core::unix(d_val); }
    }
}

fn resolve_target_cache_name(options: const http::CacheOptions&) -> const u8[:] {
    guard options.shared else { return ""; }
    if options.target_name.len > 0 {
        return options.target_name[..];
    }
    return "cdn";
}

fn invalidate_scalable_matching_url(cache: http::ScalableCache&, target_url: const u8[:]) -> i64 {
    var count: i64 = 0;
    let target_hash = hash_fnv1a(target_url);
    for i in cache.entries.len {
        guard i >= 0 && i < cache.entries.len else { break; }
        let entry .= cache.entries[i];
        if entry.is_valid {
            let exact = entry.url_hash == target_hash && entry.url[..] == target_url;
            let nvs_eq = entry.nvs.is_valid && http::are_urls_nvs_equivalent(entry.url[..], target_url, entry.nvs);
            if exact || nvs_eq {
                entry.is_valid = false;
                entry.security_zeroed = true;
                detach_scalable_lru(cache, i as i32);
                count += 1;
            }
        }
    }
    return count;
}

fn invalidate_scalable_group(
    cache:    http::ScalableCache&,
    group:    const u8[:],
    base_url: const u8[:],
) -> i64 {
    guard base_url.len > 0 else { return 0; }
    let parsed_base, base_is_rel, ok_base = parse_cache_url_for_origin(base_url);
    guard ok_base else { return 0; }
    let base_orig = url::origin(parsed_base);
    guard base_orig.scheme.len > 0 else { return 0; }

    var count: i64 = 0;
    for &entry, idx in cache.entries {
        guard entry.is_valid && http::entry_has_group(entry, group) else { continue; }
        guard is_same_cache_origin_urls(entry.url[..], base_orig, base_is_rel) else { continue; }
        entry.is_valid = false;
        entry.security_zeroed = true;
        detach_scalable_lru(cache, idx as i32);
        count += 1;
    }
    return count;
}

fn invalidate_scalable_on_unsafe(
    cache: http::ScalableCache&,
    req:   const http::Request&,
    resp:  const http::Response&,
) -> i64 {
    var canon_buf: u8[..2048] = [];
    let target_url = if canonicalize_cache_key_for_request(cache.options, req, canon_buf) {
        canon_buf[..]
    } else {
        req.url[..]
    };
    var count = invalidate_scalable_matching_url(cache, target_url);
    let base_url, base_is_rel, ok_b = parse_cache_url_for_origin(target_url);
    guard ok_b else { return count; }
    let base_orig = url::origin(base_url);
    var inv_key: u8[..2048] = [];
    if resolve_same_origin_invalidation_key(resp.header("Location"), base_url, base_orig, base_is_rel, inv_key) {
        count += invalidate_scalable_matching_url(cache, inv_key[..]);
    }
    let cloc_hdr = resp.header("Content-Location");
    if resolve_same_origin_invalidation_key(cloc_hdr, base_url, base_orig, base_is_rel, inv_key) {
        count += invalidate_scalable_matching_url(cache, inv_key[..]);
    }
    // RFC 9875 §3: Cache-Group-Invalidation is scoped to the resolved origin (fail-closed otherwise).
    for &e in resp.headers.entries {
        guard resp.headers.entry_name(e).eq_ascii_fold("cache-group-invalidation") else { continue; }
        var group_tags: http::CacheGroupTag[..32] = [];
        if http::parse_cache_group_list(resp.headers.entry_value(e), group_tags) {
            for &tag in group_tags {
                count += invalidate_scalable_group(cache, tag.name[..], target_url);
            }
        }
    }
    return count;
}

fn freshen_304_entry_common(
    entry:       http::CachedEntry&,
    options:     const http::CacheOptions&,
    resp:        const http::Response&,
    ts:          const http::CacheTimestamps&,
    req_headers: const http::HeaderMap&,
    hint_url:    const u8[:],
    method:      const u8[:],
    out_detach:  bool&,
    out_resp:    http::Response&,
) -> bool {
    out_detach = false;
    guard matches_revalidated_entry(entry, req_headers, hint_url, method) else { return false; }
    let resp_304_headers = response_headers_to_map(resp);
    // Defense(cache-304-etag-match): Rejects 304 responses whose ETag conflicts with the stored
    // entry per RFC 9111 Section 4.3.4 before mutating cached metadata or pairing bodies.
    var et_cur: i64 = 0;
    let first_etag_raw, has_etag = http::next_header_value(resp_304_headers, "", "etag", et_cur);
    if has_etag {
        let _, has_dup_etag = http::next_header_value(resp_304_headers, "", "etag", et_cur);
        guard !has_dup_etag else { return false; }
        let resp_etag = http::parse_etag(first_etag_raw.trim_lws());
        var stored_etag = entry.etag;
        if !stored_etag.valid {
            var st_cur: i64 = 0;
            let st_raw, has_st = http::next_header_value(entry.headers, "", "etag", st_cur);
            let _, has_dup_st = http::next_header_value(entry.headers, "", "etag", st_cur);
            guard has_st && !has_dup_st else { return false; }
            stored_etag = http::parse_etag(st_raw.trim_lws());
        }
        guard resp_etag.valid && stored_etag.valid else { return false; }
        let etag_ok = if resp_etag.is_weak {
            http::weak_eq(resp_etag, stored_etag)
        } else {
            http::strong_eq(resp_etag, stored_etag)
        };
        guard etag_ok else { return false; }
    }
    let saved_entry = copy(entry);
    var committed = false;
    defer if !committed {
        entry = copy(saved_entry);
        out_detach = false;
    };
    let target_name = resolve_target_cache_name(options);
    let is_custom_target = target_name.len > 0 && !target_name.eq_ascii_fold("cdn") &&
        !target_name.eq_ascii_fold("cdn-cache-control") &&
        !target_name.eq_ascii_fold("cache-control");
    var target_hdr: u8[..64] = [];
    if is_custom_target && !target_name.ends_with_fold("-cache-control") && target_name.len <= 48 {
        if !(target_hdr.try_append(target_name) && target_hdr.try_append("-cache-control")) {
            target_hdr.clear();
        }
    }
    let cc_parse_opts = http::CacheControlParseOptions {
        is_request:        false,
        ignore_cargo_cult: options.ignore_cargo_cult,
    };
    let cc_304 = http::parse_targeted_cache_control_headers(
        resp_304_headers, target_name, cc_parse_opts,
    );
    let resp_has_cc = http::has_header(resp_304_headers, "cache-control");
    let resp_has_bare = is_custom_target && http::has_header(resp_304_headers, target_name);
    let resp_has_suffixed = target_hdr.len > 0 && http::has_header(resp_304_headers, target_hdr[..]);
    let resp_has_cdn = http::has_header(resp_304_headers, "cdn-cache-control");
    // Defense(cache-304-target-suffix): Matches and strips stale bare/suffixed target headers.
    let resp_has_targeted = resp_has_bare || resp_has_suffixed || resp_has_cdn;
    guard entry.headers.try_merge_cached_headers_304(resp_304_headers) else { return false; }
    if resp_has_cc && !resp_has_targeted {
        let _ = http::remove_header(entry.headers, "cdn-cache-control");
    }
    if is_custom_target && !resp_has_bare && (resp_has_cc || resp_has_suffixed) {
        let _ = http::remove_header(entry.headers, target_name);
    }
    if target_hdr.len > 0 && !resp_has_suffixed && (resp_has_cc || resp_has_bare) {
        let _ = http::remove_header(entry.headers, target_hdr[..]);
    }

    apply_304_timestamps(entry.timestamps, ts);
    entry.cc = http::parse_targeted_cache_control_headers(
        entry.headers, target_name, cc_parse_opts,
    );
    let merged_hdrs = copy(entry.headers);
    var check_resp = http::Response { .. };
    check_resp.status_code = entry.status_code;
    check_resp.headers = copy(merged_hdrs);
    let vary_ok = refresh_entry_vary_and_nvs(entry, merged_hdrs, req_headers);
    http::sanitize_for_storage(merged_hdrs, entry.headers, options.shared, entry.cc);
    let shared_ok = is_shared_cache_permitted(options, req_headers, check_resp, entry.cc);
    let resp_evicts = cc_304.is_no_store() ||
        (options.shared && cc_304.is_private() && !options.cache_private &&
         (cc_304.private_fields.len == 0 || cc_304.private_overflow));
    let evicted_by_cc = resp_evicts || entry.cc.is_no_store() || !shared_ok ||
        (options.shared && entry.cc.is_private() && !options.cache_private &&
         (entry.cc.private_fields.len == 0 || entry.cc.private_overflow));
    if !vary_ok || evicted_by_cc {
        entry.is_valid = false;
        entry.security_zeroed = true;
        out_detach = true;
        // Keep the invalidation committed even if entry_to_response fails below (e.g. 128 headers).
        committed = true;
    }
    populate_entry_validators(entry);
    guard entry_to_response(entry, ts.response_sec, out_resp) else { return false; }
    committed = true;
    if method.eq_ascii_fold("HEAD") {
        out_resp.body.clear();
    }
    var cs_304 = http::CacheStatusEntry {
        hit:        true,
        fwd_status: 304,
        ..
    };
    let _ = cs_304.fwd.try_set("stale");
    attach_cache_status_header(options, cs_304, out_resp);
    return true;
}

inline fn freshen_scalable_304_entry(
    cache:     http::ScalableCache&,
    req:       const http::Request&,
    resp:      const http::Response&,
    ts:        const http::CacheTimestamps&,
    entry_idx: i64,
    dec:       http::ResponseDecision&,
) -> bool {
    guard resp.status_code == 304 && entry_idx >= 0 && entry_idx < cache.entries.len else {
        return false;
    }
    let entry .= cache.entries[entry_idx];
    var canon_buf: u8[..2048] = [];
    let canon_url = if canonicalize_cache_key_for_request(cache.options, req, canon_buf) {
        canon_buf[..]
    } else {
        req.url[..]
    };
    var should_detach = false;
    var out_resp = http::Response { .. };
    guard freshen_304_entry_common(
        entry, cache.options, resp, ts, req.headers, canon_url, req.method[..], should_detach, out_resp,
    ) else {
        if should_detach {
            detach_scalable_lru(cache, entry_idx as i32);
        }
        dec.response = copy(resp);
        dec.kind = http::ResponseDecisionKind.PassThrough;
        dec.entry_idx = -1;
        return false;
    }
    if should_detach {
        detach_scalable_lru(cache, entry_idx as i32);
    } else if entry.is_valid {
        touch_scalable_lru(cache, entry_idx as i32);
    }
    dec.response = copy(out_resp);
    dec.kind = http::ResponseDecisionKind.FreshenAndReturn;
    dec.entry_idx = entry_idx;
    return true;
}

fn store_scalable_response_with_ts(
    cache:     http::ScalableCache&,
    req:       const http::Request&,
    canon_url: const u8[:],
    resp:      const http::Response&,
    ts:        const http::CacheTimestamps&,
    dec:       http::ResponseDecision&,
) -> bool {
    let is_get = req.method[..].eq_ascii_fold("GET");
    let is_head = req.method[..].eq_ascii_fold("HEAD");
    guard (is_get || is_head) && !is_fat_get_or_head_request(req) else { return false; }
    guard canon_url.len > 0 && req.method.len <= 16 else { return false; }
    guard resp.body.len <= cache.max_body_cap else { return false; }

    let req_cc = http::parse_cache_control_headers(
        req.headers,
        http::CacheControlParseOptions { is_request: true, ignore_cargo_cult: cache.options.ignore_cargo_cult },
    );
    let resp_headers = response_headers_to_map(resp);
    let resp_cc = http::parse_targeted_cache_control_headers(
        resp_headers,
        resolve_target_cache_name(cache.options),
        http::CacheControlParseOptions { is_request: false, ignore_cargo_cult: cache.options.ignore_cargo_cult },
    );
    guard is_response_cacheable(cache.options, req_cc, req.headers, resp, resp_cc) else {
        return false;
    }

    var entry = http::CachedEntry {
        url_hash:        hash_fnv1a(canon_url),
        status_code:     resp.status_code,
        cc:              resp_cc,
        timestamps:      ts,
        head_only:       is_head,
        security_zeroed: false,
        is_valid:        true,
        ..
    };
    guard refresh_entry_vary_and_nvs(entry, resp_headers, req.headers) else { return false; }
    resp_headers.sanitize_for_storage(entry.headers, cache.options.shared, resp_cc);
    populate_entry_validators(entry);
    guard entry.url.try_set(canon_url) &&
          entry.method.try_set(req.method[..]) &&
          entry.body.try_set(resp.body[..]) else {
        return false;
    }

    let store_idx = upsert_scalable_cache_entry(cache, entry, req.headers);
    guard store_idx >= 0 else { return false; }
    cache.total_stores = goose_core::add_sat_i64(cache.total_stores, 1);
    var cs_store = http::CacheStatusEntry {
        stored:     true,
        fwd_status: resp.status_code,
        ..
    };
    let _ = cs_store.fwd.try_set("uri-miss");
    attach_cache_status_header(cache.options, cs_store, dec.response);
    dec.kind = http::ResponseDecisionKind.StoreAndReturn;
    dec.entry_idx = store_idx;
    return true;
}
