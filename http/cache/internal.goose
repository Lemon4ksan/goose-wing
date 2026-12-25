// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/cache/internal.goose).
// === Cache Internal Helpers (http/cache/internal.goose) ===
//
//   Shared helpers for wing_http cache modules (wing_http_internal):
//     directive parsing, LRU list ops, URL canonicalization,
//     range slicing, Vary matching, and header strip checks
//
// Usage:
//   let h = http_internal::hash_fnv1a(canon_url);
// ===
namespace wing_http_internal;

import std;
import core;
import rfc.http;
import http.cache.cache_control;
import http.cache.cache_groups;
import http.cache.engine;
import http.cache.freshness;
import http.cache.validators;
import http.headers;
import http.novarysearch;
import http.request;
import http.response;
import http.status_diagnostics;
import http.targeted_cache;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- http/cache/cache_control.goose internal helpers ----

// Extracts comma-separated or quoted field names into an inline fixed-capacity array.
//
// Example:
//   raw_val = "\"Set-Cookie\", \"Private-Token\""
//   appends names to out_fields, sets overflow=false
fn parse_field_names(raw_val: const u8[:], out_fields: u8[..64][..16]&, overflow: bool&) {
    let s = raw_val.trim_lws().trim_byte('"').trim_lws();
    guard s.len > 0 else {
        overflow = true;
        return;
    }

    var added_any = false;
    var tok = core::make_byte_tokenizer(s, ',');
    loop {
        let name_tok, ok = tok.token_next();
        guard ok else { break; }
        let trimmed_name = name_tok.trim_lws();
        if trimmed_name.len == 0 {
            continue;
        }
        if !http::is_valid_header_name(trimmed_name) {
            overflow = true;
            return;
        }
        var buf: u8[..64] = [];
        if !buf.try_set(trimmed_name) || !out_fields.try_push(buf) {
            overflow = true;
        }
        added_any = true;
    }
    if !added_any {
        overflow = true;
    }
}

// Applies qualified field-list directives (`no-cache="field"`, `private="field"`).
inline fn apply_field_list_directive(val: const u8[:], fields: u8[..64][..16]&, overflow: bool&) {
    guard val.len > 0 else {
        overflow = true;
        return;
    }
    let v_trim = val.trim_lws();
    if v_trim.len == 0 || (v_trim[0] == '"' && (v_trim.len < 2 || v_trim[v_trim.len - 1] != '"')) {
        overflow = true;
        return;
    }
    let s = v_trim.trim_byte('"').trim_lws();
    if s.len > 0 {
        parse_field_names(val, fields, overflow);
    } else {
        overflow = true;
    }
}

// Applies boolean or field-list Cache-Control directives (RFC 9111 Section 5.2).
fn apply_cache_control_boolean(name: const u8[:], val: const u8[:], cc: http::CacheControl&) -> bool {
    if name.eq_ascii_fold("no-store") { cc.flags |= http::CC_NO_STORE; return true; }
    if name.eq_ascii_fold("no-cache") {
        cc.flags |= http::CC_NO_CACHE;
        apply_field_list_directive(val, cc.no_cache_fields, cc.no_cache_overflow);
        return true;
    }
    if name.eq_ascii_fold("must-revalidate") { cc.flags |= http::CC_MUST_REVALIDATE; return true; }
    if name.eq_ascii_fold("proxy-revalidate") { cc.flags |= http::CC_PROXY_REVALIDATE; return true; }
    if name.eq_ascii_fold("must-understand") { cc.flags |= http::CC_MUST_UNDERSTAND; return true; }
    if name.eq_ascii_fold("public") { cc.flags |= http::CC_PUBLIC; return true; }
    if name.eq_ascii_fold("private") {
        cc.flags |= http::CC_PRIVATE;
        apply_field_list_directive(val, cc.private_fields, cc.private_overflow);
        return true;
    }
    if name.eq_ascii_fold("immutable") { cc.flags |= http::CC_IMMUTABLE; return true; }
    if name.eq_ascii_fold("only-if-cached") { cc.flags |= http::CC_ONLY_IF_CACHED; return true; }
    if name.eq_ascii_fold("no-transform") { cc.flags |= http::CC_NO_TRANSFORM; return true; }
    return false;
}

// Applies delta-seconds numeric Cache-Control directives.
// Defense(cache-dup-cc-directive): Marks freshness invalid when repeated max-age, s-maxage, or
// min-fresh directives disagree so a later laxer value cannot override an earlier stricter limit.
fn apply_cache_control_numeric(name: const u8[:], val: const u8[:], cc: http::CacheControl&) -> bool {
    if name.eq_ascii_fold("max-age") {
        let secs, ok = http::parse_delta_seconds(val);
        if !ok {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else if (cc.flags & http::CC_HAS_MAX_AGE) != 0 && cc.max_age != secs {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else {
            cc.flags |= http::CC_HAS_MAX_AGE;
            cc.max_age = secs;
        }
        return true;
    }
    if name.eq_ascii_fold("s-maxage") {
        let secs, ok = http::parse_delta_seconds(val);
        if !ok {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else if (cc.flags & http::CC_HAS_S_MAXAGE) != 0 && cc.s_maxage != secs {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else {
            cc.flags |= http::CC_HAS_S_MAXAGE;
            cc.s_maxage = secs;
        }
        return true;
    }
    if name.eq_ascii_fold("max-stale") {
        if val.len > 0 {
            let secs, ok = http::parse_delta_seconds(val);
            if ok {
                cc.flags |= http::CC_HAS_MAX_STALE;
                cc.max_stale = secs;
            }
        } else {
            cc.flags |= http::CC_HAS_MAX_STALE;
            cc.max_stale = -1;
        }
        return true;
    }
    if name.eq_ascii_fold("min-fresh") {
        let secs, ok = http::parse_delta_seconds(val);
        if !ok {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else if (cc.flags & http::CC_HAS_MIN_FRESH) != 0 && cc.min_fresh != secs {
            cc.flags |= http::CC_INVALID_FRESHNESS;
        } else {
            cc.flags |= http::CC_HAS_MIN_FRESH;
            cc.min_fresh = secs;
        }
        return true;
    }
    if name.eq_ascii_fold("stale-while-revalidate") {
        let secs, ok = http::parse_delta_seconds(val);
        if ok { cc.flags |= http::CC_STALE_WHILE_REVALIDATE; cc.stale_while_revalidate = secs; }
        return true;
    }
    if name.eq_ascii_fold("stale-if-error") {
        let secs, ok = http::parse_delta_seconds(val);
        if ok { cc.flags |= http::CC_STALE_IF_ERROR; cc.stale_if_error = secs; }
        return true;
    }
    return false;
}

// Dispatches a single name[=value] directive token.
fn apply_directive(name: const u8[:], val: const u8[:], cc: http::CacheControl&, ignore_cargo_cult: bool) {
    if apply_cache_control_boolean(name, val, cc) { return; }
    if apply_cache_control_numeric(name, val, cc) { return; }
    if ignore_cargo_cult && (name.eq_ascii_fold("pre-check") || name.eq_ascii_fold("post-check")) {
        // Legacy IE directives safely ignored
    }
}

// ---- http/cache/engine.goose internal helpers ----

// Computes FNV-1a hash of a byte slice for fast URL pre-matching.
fn hash_fnv1a(s: const u8[:]) -> u32 {
    var h: u32 = 2166136261;
    for b in s {
        h ^= b;
        h *= 16777619;
    }
    return h;
}

inline fn advance_monotonic_for_age(cur_ts: http::CacheTimestamps&, cur_now_sec: i64, orig_now_sec: i64) {
    if cur_ts.has_monotonic {
        let diff_sec = core::sub_sat_i64(cur_now_sec, orig_now_sec);
        if diff_sec > 0 {
            let delta_ns = core::mul_sat_u64(diff_sec as u64, 1000000000);
            cur_ts.now_mono_ns = core::add_sat_u64(cur_ts.now_mono_ns, delta_ns);
        }
    }
}

// Converts a CachedEntry to an application Response, attaching calculated Age header (RFC 9111 §5.1).
// Returns false if buffer capacities are exceeded (Invariant 13).
fn entry_to_response(entry: const http::CachedEntry&, cur_now_sec: i64, out_resp: http::Response&) -> bool {
    guard entry.url.len <= out_resp.effective_url.cap &&
          entry.method.len <= out_resp.final_method.cap else {
        return false;
    }
    guard out_resp.effective_url.try_set(entry.url[..]) &&
          out_resp.final_method.try_set(entry.method[..]) else {
        return false;
    }
    var committed = false;
    defer if !committed {
        out_resp.headers.clear();
        out_resp.trailers.clear();
        out_resp.body.clear();
        out_resp.presence_mask = 0;
    };
    out_resp.status_code = entry.status_code;
    out_resp.body.clear();
    out_resp.body.append(entry.body[..]);
    out_resp.headers.clear();
    out_resp.trailers.clear();
    out_resp.presence_mask = 0;
    out_resp.had_te_cl_conflict = false;
    out_resp.body_limit_exceeded = false;

    for &h_entry in entry.headers.entries {
        let h_name = http::entry_name(entry.headers, h_entry);
        let h_val = http::entry_value(entry.headers, h_entry);
        guard h_name.len > 0 else { continue; }
        if !h_name.eq_ascii_fold("age") {
            guard http::append_header(out_resp.headers, h_name, h_val) else {
                return false;
            }
            http::update_response_presence(out_resp, h_name);
        }
    }

    var cur_ts = entry.timestamps;
    cur_ts.now_sec = cur_now_sec;
    advance_monotonic_for_age(cur_ts, cur_now_sec, entry.timestamps.now_sec);
    let date_raw = entry.headers.get_header("date");
    var date_sec = cur_ts.response_sec;
    if date_raw.len > 0 {
        let d, ok_d = core::parse_http_date(date_raw);
        if ok_d { date_sec = core::unix(d); }
    }
    let apparent_age = http::compute_apparent_age(cur_ts.response_sec, date_sec);
    let orig_age = http::parse_age_header(entry.headers.get_header("age"));
    let cur_age = http::compute_current_age(apparent_age, orig_age, cur_ts);

    var age_str: u8[..64] = [];
    format(age_str, cur_age);
    guard http::append_header(out_resp.headers, "Age", age_str[..]) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn try_acquire_matching_slot(slot: http::WriterSlot&, now_ms: i64, eff_timeout: i64) -> bool {
    if slot.active && slot.status == http::CacheLockStatus.Waiting {
        let elapsed = core::sub_sat_i64(now_ms, slot.acquired_at_ms);
        guard elapsed >= slot.age_timeout_ms else { return false; }
        slot.status = http::CacheLockStatus.Waiting;
        slot.acquired_at_ms = now_ms;
        slot.age_timeout_ms = eff_timeout;
        slot.stale_writer = true;
        return true;
    }
    slot.active = true;
    slot.acquired_at_ms = now_ms;
    slot.age_timeout_ms = eff_timeout;
    slot.status = http::CacheLockStatus.Waiting;
    slot.stale_writer = false;
    return true;
}

fn find_active_writer_flight(writers: const http::CacheWriters&, key: const u8[:]) -> i64 {
    for &flight, idx in writers.flights {
        if flight.is_active && flight.key[..] == key {
            return idx;
        }
    }
    return -1;
}

fn finalize_inflight_cache_writer(
    writers:             http::CacheWriters&,
    method:              const u8[:],
    url:                 const u8[:],
    stored_or_freshened: bool,
    status_code:         i32,
) {
    guard method.eq_ascii_fold("GET") || method.eq_ascii_fold("HEAD") else { return; }
    let flight_idx = find_active_writer_flight(writers, url);
    if flight_idx >= 0 {
        if stored_or_freshened {
            writers.finish_writer(flight_idx);
        } else {
            writers.abort_writer(flight_idx);
        }
    }
    let is_5xx = status_code >= 500 && status_code < 600;
    let lock_status = if is_5xx && !stored_or_freshened {
        http::CacheLockStatus.TransientError
    } else if stored_or_freshened {
        http::CacheLockStatus.Done
    } else {
        http::CacheLockStatus.GiveUp
    };
    writers.release_with_status(hash_fnv1a(url), lock_status);
}

// Detaches entry at idx from the intrusive LRU list without copying struct data.
fn lru_detach(cache: http::Cache&, idx: i32) {
    let idx_i = idx as i64;
    guard idx_i >= 0 && idx_i < cache.entries.len else { return; }
    let p = cache.entries[idx_i].prev_lru;
    let n = cache.entries[idx_i].next_lru;
    let p_i = p as i64;
    let n_i = n as i64;
    if p_i >= 0 && p_i < cache.entries.len {
        cache.entries[p_i].next_lru = n;
    } else if p < 0 {
        cache.lru_head = n;
    }
    if n_i >= 0 && n_i < cache.entries.len {
        cache.entries[n_i].prev_lru = p;
    } else if n < 0 {
        cache.lru_tail = p;
    }
    cache.entries[idx_i].prev_lru = -1;
    cache.entries[idx_i].next_lru = -1;
}

// Pushes entry at idx to the MRU head of the intrusive LRU list in O(1).
fn lru_push_front(cache: http::Cache&, idx: i32) {
    let idx_i = idx as i64;
    guard idx_i >= 0 && idx_i < cache.entries.len else { return; }
    let head = cache.lru_head;
    cache.entries[idx_i].next_lru = head;
    cache.entries[idx_i].prev_lru = -1;
    let head_i = head as i64;
    if head_i >= 0 && head_i < cache.entries.len {
        cache.entries[head_i].prev_lru = idx;
    } else {
        cache.lru_tail = idx;
    }
    cache.lru_head = idx;
}

// Promotes accessed entry to MRU head.
fn lru_touch(cache: http::Cache&, idx: i64) {
    lru_detach(cache, idx as i32);
    lru_push_front(cache, idx as i32);
}

// Returns a copy of response headers with `status_code` populated.
fn response_headers_to_map(resp: const http::Response&) -> http::HeaderMap {
    var map = copy(resp.headers);
    map.status_code = resp.status_code;
    return map;
}

inline fn has_unsafe_target_encoding(raw_url: const u8[:]) -> bool {
    for i in raw_url.len {
        let b = raw_url[i];
        if b <= 0x1F || b == 0x7F { return true; }
        if b == '%' && i + 2 < raw_url.len {
            let hi = raw_url[i + 1];
            let lo = raw_url[i + 2];
            if hi == '0' && (lo == '0' || lo == '9' || lo == 'a' || lo == 'A' || lo == 'd' || lo == 'D') {
                return true;
            }
        }
    }
    return false;
}

// Returns the normalized href of a parsed URL with any `#fragment` stripped.
inline fn href_without_fragment(u: const core::Url&) -> const u8[:] {
    let full = core::href(u);
    let hs = u.hash_start as i64;
    guard hs >= 0 && hs <= full.len else { return full; }
    return full[..hs];
}

// RFC 3986 Section 3.1: Scheme - Matches `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`.
inline fn has_url_scheme_prefix(s: const u8[:]) -> bool {
    guard s.len >= 2 && core::is_ascii_alpha(s[0]) else { return false; }
    for i in 1..s.len {
        let b = s[i];
        if b == ':' { return true; }
        let ok_ch = core::is_ascii_alphanumeric(b) || b == '+' || b == '-' || b == '.';
        if !ok_ch { return false; }
    }
    return false;
}

inline fn canonicalize_relative_cache_url(raw_url: const u8[:], out: u8[..2048]&) -> bool {
    guard !(raw_url.len >= 2 && raw_url[1] == '\\') else { return false; }
    let base_u, err_b = core::parse_url("http://cache.invalid");
    guard err_b == core::UrlParseError.None && base_u.valid else { return false; }
    let rel_u, err_r = core::parse_url_with_base(raw_url, base_u);
    guard err_r == core::UrlParseError.None && rel_u.valid else { return false; }
    let path_part = core::pathname(rel_u);
    guard !path_part.contains_byte(';') else { return false; }
    if raw_url.len >= 2 && raw_url[1] == '/' {
        let clean = href_without_fragment(rel_u);
        let strip_off = core::add_sat_i64(rel_u.scheme_end, 1);
        guard rel_u.scheme_end > 0 && strip_off >= 0 && strip_off <= clean.len else { return false; }
        return out.try_set(clean[strip_off..]);
    }
    guard core::hostname(rel_u) == "cache.invalid" else { return false; }
    if !out.try_append(path_part) || !out.try_append(core::search(rel_u)) {
        out.clear();
        return false;
    }
    return true;
}

inline fn is_valid_cache_host_header(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        if b <= 0x20 || b >= 0x7F || b == '/' || b == '\\' || b == '?' || b == '#' || b == '@' {
            return false;
        }
    }
    return true;
}

fn scope_origin_cache_url_by_host(
    host_raw:   const u8[:],
    origin_key: const u8[:],
    is_https:   bool,
    out:        u8[..2048]&,
) -> bool {
    guard is_valid_cache_host_header(host_raw) else { return false; }
    var candidate: u8[..2048] = [];
    let scheme = if is_https { "https://" } else { "http://" };
    guard candidate.try_append(scheme) else { return false; }
    guard candidate.try_append(host_raw) else { return false; }
    guard candidate.try_append(origin_key) else { return false; }
    let parsed, err = core::parse_url(candidate[..]);
    guard err == core::UrlParseError.None && parsed.valid else { return false; }
    guard core::username(parsed).len == 0 && core::password(parsed).len == 0 else {
        return false;
    }
    guard !core::pathname(parsed).contains_byte(';') else { return false; }
    return out.try_set(href_without_fragment(parsed));
}

// Canonicalizes a cache key for a request, scoping origin-form URLs by
// normalized Host when operating as a shared cache (RFC 9111 Section 4.1).
//
// Example:
//   options.shared = true, req.url = "/config", Host: "Api.Example"
//   out becomes "http://api.example/config", returns: true
fn canonicalize_cache_key_for_request(
    options: const http::CacheOptions&,
    req:     const http::Request&,
    out:     u8[..2048]&,
) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    guard canonicalize_cache_url(req.url[..], out) else { return false; }
    if !options.shared {
        committed = true;
        return true;
    }
    let key = out[..];
    if has_url_scheme_prefix(key) {
        committed = true;
        return true;
    }
    guard key.len > 0 && key[0] == '/' && !(key.len >= 2 && key[1] == '/') else {
        return false;
    }
    var cursor: i64 = 0;
    let first_host, has_host = http::next_header_value(req.headers, "", "host", cursor);
    guard has_host else { return false; }
    let _, has_dup_host = http::next_header_value(req.headers, "", "host", cursor);
    guard !has_dup_host else { return false; }
    guard scope_origin_cache_url_by_host(first_host.trim_lws(), key, req.is_https, out) else {
        return false;
    }
    committed = true;
    return true;
}

fn canonicalize_cache_url(raw_url: const u8[:], out: u8[..2048]&) -> bool {
    out.clear();
    guard raw_url.len > 0 && raw_url.len <= 2048 && !has_unsafe_target_encoding(raw_url) else {
        return false;
    }
    if has_url_scheme_prefix(raw_url) {
        let parsed, err = core::parse_url(raw_url);
        guard err == core::UrlParseError.None && parsed.valid else { return false; }
        guard !core::pathname(parsed).contains_byte(';') else { return false; }
        return out.try_set(href_without_fragment(parsed));
    }
    if raw_url[0] == '/' {
        return canonicalize_relative_cache_url(raw_url, out);
    }
    let no_frag, _, _ = raw_url.split_once_byte('#');
    guard no_frag.len > 0 && !no_frag.contains_byte(';') else { return false; }
    return out.try_set(no_frag);
}

// Parses an absolute or origin-form relative cache URL against a synthetic base origin.
//
// Example:
//   raw_url = "/items?x=1"
//   returns: url(http://cache.invalid/items?x=1), is_rel = true, ok = true
fn parse_cache_url_for_origin(raw_url: const u8[:]) -> core::Url, bool, bool {
    guard raw_url.len > 0 && raw_url.len <= 2048 else {
        return core::Url { .. }, false, false;
    }
    if has_url_scheme_prefix(raw_url) {
        let parsed, err = core::parse_url(raw_url);
        return parsed, false, err == core::UrlParseError.None && parsed.valid;
    }
    guard !(raw_url.len >= 2 && raw_url[0] == '/' && (raw_url[1] == '/' || raw_url[1] == '\\')) else {
        return core::Url { .. }, false, false;
    }
    let base_u, err_b = core::parse_url("http://cache.invalid");
    guard err_b == core::UrlParseError.None && base_u.valid else {
        return core::Url { .. }, false, false;
    }
    let rel_u, err_r = core::parse_url_with_base(raw_url, base_u);
    let ok_rel = err_r == core::UrlParseError.None && rel_u.valid && core::hostname(rel_u) == "cache.invalid";
    if !ok_rel {
        return core::Url { .. }, false, false;
    }
    return rel_u, true, true;
}

fn resolve_same_origin_invalidation_key(
    header_raw:  const u8[:],
    base_url:    const core::Url&,
    base_orig:   const core::Origin&,
    base_is_rel: bool,
    out_key:     u8[..2048]&,
) -> bool {
    out_key.clear();
    var committed = false;
    defer if !committed { out_key.clear(); };
    guard header_raw.len > 0 && base_url.valid else { return false; }
    if base_is_rel && has_url_scheme_prefix(header_raw) {
        return false;
    }
    let target_url, err = core::parse_url_with_base(header_raw, base_url);
    guard err == core::UrlParseError.None && target_url.valid else { return false; }
    let target_orig = core::origin_from_url(target_url);
    guard core::is_same_origin(target_orig, base_orig) else { return false; }
    if base_is_rel {
        guard out_key.try_append(core::pathname(target_url)) &&
              out_key.try_append(core::search(target_url)) else {
            return false;
        }
        committed = true;
        return true;
    }
    guard out_key.try_set(href_without_fragment(target_url)) else { return false; }
    committed = true;
    return true;
}

inline fn is_same_cache_origin_urls(
    entry_raw:   const u8[:],
    base_orig:   const core::Origin&,
    base_is_rel: bool,
) -> bool {
    let entry_url, entry_rel, ok_u = parse_cache_url_for_origin(entry_raw);
    guard ok_u && entry_rel == base_is_rel else { return false; }
    return core::is_same_origin(core::origin_from_url(entry_url), base_orig);
}

fn has_nonempty_header_entry(map: const http::HeaderMap&, name: const u8[:]) -> bool {
    for &entry in map.entries {
        if http::entry_name(map, entry).eq_ascii_fold(name) &&
            http::entry_value(map, entry).trim_lws().len > 0 {
            return true;
        }
    }
    return false;
}

// Defense(cache-reval-valid-check): Requires entry.is_valid && !entry.security_zeroed so
// invalidated slots cannot resurrect on 304; sibling guards check Cache-Group origin and 5xx
// codes.
fn matches_revalidated_entry(
    entry:       const http::CachedEntry&,
    req_headers: const http::HeaderMap&,
    canon_url:   const u8[:],
    method:      const u8[:],
) -> bool {
    guard entry.is_valid && !entry.security_zeroed else { return false; }
    if canon_url.len > 0 {
        let target_hash = hash_fnv1a(canon_url);
        let exact = entry.url_hash == target_hash && entry.url[..] == canon_url;
        let nvs_eq = entry.nvs.is_valid && http::are_urls_nvs_equivalent(entry.url[..], canon_url, entry.nvs);
        guard exact || nvs_eq else { return false; }
    }
    if method.len > 0 && method.eq_ascii_fold("GET") && entry.head_only {
        return false;
    }
    return !entry.vary.has_star && entry.vary.matches_vary(req_headers);
}

inline fn is_fat_get_or_head_request(req: const http::Request&) -> bool {
    if req.body.len > 0 || http::has_header(req.headers, rfc::HEADER_TRANSFER_ENCODING) {
        return true;
    }
    if http::has_header(req.headers, rfc::HEADER_CONTENT_LENGTH) {
        let cl_raw = req.headers.get_header("content-length");
        let cl_val, ok_cl = http::validate_content_length_value(cl_raw);
        return !ok_cl || cl_val > 0;
    }
    return false;
}

// Checks if request contains Authorization or Proxy-Authorization.
fn request_has_authorization(req_headers: const http::HeaderMap&) -> bool {
    return req_headers.has_header("authorization") || req_headers.has_header("proxy-authorization");
}

// Searches cache entries for matching URL and valid Vary variant.
// Returns entry index or -1 on miss.
fn find_matching_entry(
    entries:     const http::CachedEntry[:],
    req_url:     const u8[:],
    req_hash:    u32,
    req_headers: const http::HeaderMap&,
    is_get:      bool,
) -> i64 {
    var matched_idx:      i64 = -1;
    var newest_date_unix: i64 = core::I64_MIN;

    for &entry, idx in entries {
        if !entry.is_valid || entry.security_zeroed { continue; }
        let exact_match = entry.url_hash == req_hash && entry.url[..] == req_url;
        if !exact_match && !http::are_urls_nvs_equivalent(entry.url[..], req_url, entry.nvs) { continue; }
        if is_get && entry.head_only { continue; }
        if entry.vary.has_star { continue; }
        if !entry.vary.matches_vary(req_headers) { continue; }

        let date_raw = entry.headers.get_header("date");
        var d_unix: i64 = 0;
        if date_raw.len > 0 {
            let d_val, ok_d = core::parse_http_date(date_raw);
            if ok_d { d_unix = core::unix(d_val); }
        }
        // Defense(pre-1970-date): start at I64_MIN instead of -1 so valid
        // pre-1970 HTTP-dates (negative Unix seconds) are not dropped as cache misses.
        if d_unix >= newest_date_unix {
            newest_date_unix = d_unix;
            matched_idx = idx;
        }
    }
    return matched_idx;
}

fn evaluate_suffix_byte_range(end_str: const u8[:], total_len: i64) -> i32, i64, i64 {
    // Defense(rfc9110-range-syntax): parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.
    let raw_suffix, ok_s = core::parse_dec_bounded(end_str, 19, 922337203685477580, 7);
    guard ok_s else { return 200, 0, 0; }
    let suffix_len = raw_suffix as i64;
    if suffix_len == 0 || total_len <= 0 { return 416, 0, 0; }
    let eff_suffix = min(suffix_len, total_len);
    return 206, core::sub_sat_i64(total_len, eff_suffix), core::sub_sat_i64(total_len, 1);
}

// Evaluates a single byte-range-spec (`bytes=first-last`, `bytes=first-`, `bytes=-suffix`)
// against `total_len` (RFC 9110 §14.1.2). Returns (status_code: 200|206|416, first_pos, last_pos).
fn evaluate_single_byte_range(raw_range: const u8[:], total_len: i64) -> i32, i64, i64 {
    let trimmed = raw_range.trim_lws();
    guard trimmed.len > 6 && trimmed.starts_with_fold("bytes=") else { return 200, 0, 0; }
    let spec = trimmed[6..];
    guard !spec.contains_byte(',') else { return 200, 0, 0; }
    let start_str, end_str, has_dash = spec.split_once_byte('-');
    guard has_dash else { return 200, 0, 0; }

    if start_str.len == 0 {
        return evaluate_suffix_byte_range(end_str, total_len);
    }

    // Defense(rfc9110-range-syntax): parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.
    let raw_first, ok_f = core::parse_dec_bounded(start_str, 19, 922337203685477580, 7);
    guard ok_f else { return 200, 0, 0; }
    let first_pos = raw_first as i64;
    var last_pos = core::sub_sat_i64(total_len, 1);
    if end_str.len > 0 {
        let raw_last, ok_l = core::parse_dec_bounded(end_str, 19, 922337203685477580, 7);
        guard ok_l && (raw_last as i64) >= first_pos else { return 200, 0, 0; }
        last_pos = raw_last as i64;
    }
    if total_len <= 0 || first_pos >= total_len {
        return 416, 0, 0;
    }
    return 206, first_pos, min(last_pos, core::sub_sat_i64(total_len, 1));
}

// Defense(header-cap-rollback): stage framing headers in a copied HeaderMap before mutating
// resp so a full HeaderMap cannot drop Content-Length or overwrite a prior Content-Range.
fn try_set_range_headers(resp: http::Response&, content_range: const u8[:], content_length: const u8[:]) -> bool {
    var staged = copy(resp.headers);
    guard http::try_set_header(staged, "Content-Range", content_range, false) &&
          http::try_set_header(staged, "Content-Length", content_length, false) else {
        return false;
    }
    resp.headers = staged;
    http::update_response_presence(resp, "Content-Range");
    http::update_response_presence(resp, "Content-Length");
    return true;
}

fn populate_cached_206_response(entry: const http::CachedEntry&, first_pos: i64, last_pos: i64, resp: http::Response&) {
    let total_len = entry.body.len;
    let slice_end = core::add_sat_i64(last_pos, 1);
    guard first_pos >= 0 && slice_end >= first_pos && slice_end <= entry.body.len else { return; }
    let body_slice = entry.body[first_pos..slice_end];
    let slice_len = core::sub_sat_i64(slice_end, first_pos);
    var cr_206: u8[..80] = "bytes ";
    first_pos.format_i64_dec(cr_206);
    cr_206.push('-');
    last_pos.format_i64_dec(cr_206);
    cr_206.push('/');
    total_len.format_i64_dec(cr_206);
    var cl_str: u8[..32] = [];
    slice_len.format_i64_dec(cl_str);
    guard try_set_range_headers(resp, cr_206[..], cl_str[..]) else { return; }
    resp.status_code = rfc::STATUS_PARTIAL_CONTENT;
    resp.body.clear();
    resp.body.append(body_slice);
}

fn apply_cached_range_if_requested(entry: const http::CachedEntry&, req: const http::Request&, resp: http::Response&) {
    guard entry.status_code == rfc::STATUS_OK && req.method[..].eq_ascii_fold("GET") else { return; }
    let range_hdr = req.headers.get_header("range");
    guard range_hdr.len > 0 else { return; }

    let if_range_hdr = req.headers.get_header("if-range");
    if if_range_hdr.len > 0 && !http::evaluate_cache_if_range(if_range_hdr, entry.etag, entry.last_modified_sec) {
        return;
    }

    let total_len = entry.body.len;
    let status, first_pos, last_pos = evaluate_single_byte_range(range_hdr, total_len);
    if status == rfc::STATUS_RANGE_NOT_SATISFIABLE {
        var cr_416: u8[..64] = "bytes */";
        total_len.format_i64_dec(cr_416);
        guard try_set_range_headers(resp, cr_416[..], "0") else { return; }
        resp.status_code = rfc::STATUS_RANGE_NOT_SATISFIABLE;
        resp.body.clear();
    } else if status == 206 {
        populate_cached_206_response(entry, first_pos, last_pos, resp);
    }
}

// ---- http/cache/freshness.goose internal helpers ----

// Computes freshness lifetime from Expires header relative to ref_sec (RFC 9111 §4.2.1 & §5.3).
// If Expires is "0" or invalid date format, lifetime is 0 and immediately stale (RFC 9111 §5.3 & §4.2.2).
fn compute_expires_lifetime(resp_headers: const http::HeaderMap&, ref_sec: i64) -> i64, bool {
    let expires_raw = http::get_header(resp_headers, "expires");
    let trimmed = expires_raw.trim_lws();
    guard trimmed.len > 0 else { return 0, false; }

    let exp_time, ok_exp = core::parse_http_date(trimmed);
    // RFC 9111 §5.3 & §4.2.2: An invalid date format (or "0") means immediately stale (lifetime = 0)
    // and prevents fallback to heuristic freshness from Last-Modified.
    guard ok_exp else { return 0, true; }

    let date_raw = http::get_header(resp_headers, "date");
    var base_sec = ref_sec;
    if date_raw.len > 0 {
        let d_time, ok_d = core::parse_http_date(date_raw);
        if ok_d { base_sec = core::unix(d_time); }
    }

    let diff = core::sub_sat_i64(core::unix(exp_time), base_sec);
    return max(0, diff), true;
}

// Computes heuristic freshness lifetime (default 10% of Date - Last-Modified) (RFC 9111 §4.2.2).
fn compute_last_modified_heuristic(
    resp_headers:       const http::HeaderMap&,
    ref_sec:            i64,
    heuristic_fraction: i64,
) -> i64 {
    guard rfc::is_heuristically_cacheable_status(resp_headers.status_code) else { return 0; }

    let lm_raw = http::get_header(resp_headers, "last-modified");
    guard lm_raw.len > 0 else { return 0; }

    let lm_time, ok_lm = core::parse_http_date(lm_raw);
    guard ok_lm else { return 0; }

    let date_raw = http::get_header(resp_headers, "date");
    var base_sec = ref_sec;
    if date_raw.len > 0 {
        let d_time, ok_d = core::parse_http_date(date_raw);
        if ok_d { base_sec = core::unix(d_time); }
    }

    let delta = core::sub_sat_i64(base_sec, core::unix(lm_time));
    guard delta > 0 else { return 0; }

    let heuristic = core::mul_sat_i64(delta, heuristic_fraction) / 100;
    return max(0, heuristic);
}

// Evaluates whether serving stale response is permitted under max-stale or stale-while-revalidate.
// Invariant(cache-stale-nonneg): Requires current_age >= lifetime before checking max-stale,
// stale-while-revalidate, or stale-if-error so fresh entries stay bound.
fn evaluate_stale_allowance(
    resp_cc:     const http::CacheControl&,
    req_cc:      const http::CacheControl&,
    current_age: i64,
    lifetime:    i64,
    policy:      http::FreshnessPolicy,
    out_swr:     bool&,
) -> bool {
    out_swr = false;
    guard !http::is_max_stale_blocked(resp_cc, policy) else { return false; }
    guard current_age >= lifetime else { return false; }

    let stale_sec = core::sub_sat_i64(current_age, lifetime);

    // 1. Client max-stale (RFC 9111 Section 5.2.1: Request Directives - Client max-stale directive)
    if http::has_max_stale(req_cc) {
        if req_cc.max_stale < 0 || stale_sec <= req_cc.max_stale {
            return true;
        }
    }

    // 2. Server stale-while-revalidate (RFC 5861 Section 3)
    if http::has_stale_while_revalidate(resp_cc) && resp_cc.stale_while_revalidate >= 0 {
        if stale_sec <= resp_cc.stale_while_revalidate {
            out_swr = true;
            return true;
        }
    }

    return false;
}

// Evaluates whether a stale cached response can be served during upstream error (RFC 5861 Section 4).
fn evaluate_stale_if_error(
    resp_cc:     const http::CacheControl&,
    req_cc:      const http::CacheControl&,
    current_age: i64,
    lifetime:    i64,
    policy:      http::FreshnessPolicy,
) -> bool {
    guard !http::is_max_stale_blocked(resp_cc, policy) else { return false; }
    guard current_age >= lifetime else { return false; }
    let stale_sec = core::sub_sat_i64(current_age, lifetime);

    var max_sie: i32 = -1;
    if http::has_stale_if_error(req_cc) && req_cc.stale_if_error >= 0 {
        max_sie = req_cc.stale_if_error;
    } else if http::has_stale_if_error(resp_cc) && resp_cc.stale_if_error >= 0 {
        max_sie = resp_cc.stale_if_error;
    }

    if max_sie >= 0 {
        return stale_sec <= max_sie;
    }
    return false;
}

// ---- http/cache/validators.goose internal helpers ----

fn read_next_etag_token(s: const u8[:], cursor: i64&) -> const u8[:] {
    let c = cursor;
    guard c >= 0 && c <= s.len else { return ""; }
    let rem = s[c..].trim_start_bytes(" \t,");
    cursor = s.len - rem.len;
    let rem_len = rem.len;
    guard rem_len > 0 else { return ""; }

    var in_quotes = false;
    var end_idx: i64 = 0;
    while end_idx < rem_len {
        guard end_idx >= 0 && end_idx < rem.len else { break; }
        let b = rem[end_idx];
        if b == '"' {
            in_quotes = !in_quotes;
        } else if b == ',' && !in_quotes {
            break;
        }
        end_idx++;
    }
    let tag = rem[..end_idx].trim_lws();
    cursor += if end_idx < rem_len { end_idx + 1 } else { end_idx };
    return tag;
}

// Checks if field_name already exists in recorded vary items.
fn has_vary_field(items: const http::VaryItem[..16]&, field_name: const u8[:]) -> bool {
    for &item in items {
        if item.name[..].eq_ascii_fold(field_name) { return true; }
    }
    return false;
}

// Extracts canonical header value from request headers for Vary recording.
//
// Example:
//   field_name = "Accept-Encoding", req_headers has "Accept-Encoding: gzip"
//   returns: true, out_val="gzip", is_oversized=false
fn extract_vary_value(
    req_headers:  const http::HeaderMap&,
    field_name:   const u8[:],
    out_val:      u8[..256]&,
    is_oversized: bool&,
) -> bool {
    guard http::has_header(req_headers, field_name) else { return false; }
    var val_buf: u8[..512] = [];
    let ok_c = http::get_combined(req_headers, field_name, val_buf, 512);
    guard ok_c else {
        is_oversized = true;
        return false;
    }
    let raw = val_buf[..].trim_lws();

    guard out_val.try_append(raw) else {
        is_oversized = true;
        return false;
    }
    return true;
}

// Checks whether a header must be stripped prior to storage in cache.
// Defense(cache-strip-vary-304): Strips only listed private/no-cache fields, fails closed on >512
// B combined Vary values, and merges multi-line 304 headers in two passes with rollback.
fn should_strip_from_cache(entry_flags: u8, name: const u8[:], shared: bool, cc: const http::CacheControl&) -> bool {
    if (entry_flags & http::HEADER_FLAG_SECURITY_STATE) != 0 ||
       name.eq_ascii_fold("strict-transport-security") ||
       name.eq_ascii_fold("x-content-type-options") ||
       name.eq_ascii_fold("x-webkit-csp") ||
       name.starts_with_fold("x-content-") ||
       name.starts_with_fold("x-webkit-") {
        return true;
    }
    if (entry_flags & http::HEADER_FLAG_CHALLENGE) != 0 ||
       name.eq_ascii_fold("www-authenticate") ||
       name.eq_ascii_fold("proxy-authenticate") {
        return true;
    }
    if shared && ((entry_flags & http::HEADER_FLAG_COOKIE_STATE) != 0 ||
       name.eq_ascii_fold("set-cookie") ||
       name.eq_ascii_fold("set-cookie2") ||
       name.eq_ascii_fold("clear-site-data")) {
        return true;
    }
    if shared && (cc.flags & http::CC_PRIVATE) != 0 {
        for &f in cc.private_fields {
            if f[..].eq_ascii_fold(name) { return true; }
        }
    }
    if (cc.flags & http::CC_NO_CACHE) != 0 {
        for &f in cc.no_cache_fields {
            if f[..].eq_ascii_fold(name) { return true; }
        }
    }
    return false;
}
