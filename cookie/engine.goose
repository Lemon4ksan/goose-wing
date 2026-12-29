// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// In-memory cookie jar with hierarchical indexing and priority eviction
// (RFC 6265bis, CHIPS).
// ============================================================================
// In-Memory Cookie Jar Engine (cookie/engine.goose, RFC 6265bis, CHIPS)
// ----------------------------------------------------------------------------
//   CanonicalCookieJar.cookies[>..]
//     -> set_cookie_header / set_canonical_cookie -> domain/global/CHIPS GC
//     -> get_canonical_cookies_for_request (longest path, earliest creation)
//     -> build_cookie_header / encode_cookie_header_to_map
//
// Usage:
//   var jar = cookie::CanonicalCookieJar { .. };
//   let _ = jar.set_cookie_header("https://example.com/", "a=1; Secure", now_us);
// ============================================================================
namespace wing_cookie;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .limits;
import .constants;
import .canonical;
import .psl;
import .policy;
import .parser;
import .store;
import http.headers;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;
namespace http = wing_http;

// ---- canonical cookie jar container ----------------------------------------

// Client/browser-side cookie jar indexed by normalized domain hash with priority eviction and
// CHIPS partition-key isolation.
//
// For a server handling one HTTP request and emitting only changed Set-Cookie headers, use
// ServerCookieDeltaJar (canonical.goose) instead.
struct CanonicalCookieJar {
    max_cookies_per_domain:    i64 = cookie_internal::K_DOMAIN_MAX_COOKIES,
    target_cookies_per_domain: i64 = cookie_internal::K_DOMAIN_TARGET_COOKIES,

    quota_low:    i64 = cookie_internal::K_DOMAIN_COOKIES_QUOTA_LOW,
    quota_medium: i64 = cookie_internal::K_DOMAIN_COOKIES_QUOTA_MEDIUM,
    quota_high:   i64 = cookie_internal::K_DOMAIN_COOKIES_QUOTA_HIGH,

    max_cookies_global:    i64 = cookie_internal::K_MAX_COOKIES,
    purge_cookies_global:  i64 = cookie_internal::K_PURGE_COOKIES,
    target_cookies_global: i64 = cookie_internal::K_GLOBAL_TARGET_COOKIES,

    seq_counter: i64 = 1,

    overwritten_count:          i64  = 0,
    evicted_expired_count:      i64  = 0,
    evicted_domain_count:       i64  = 0,
    evicted_global_count:       i64  = 0,
    evicted_chips_count:        i64  = 0,
    expired_overwrite_count:    i64  = 0,
    rejected_security_count:    i64  = 0,
    strict_secure_cookies:      bool = false,
    access_update_threshold_us: i64  = cookie_internal::K_ACCESS_UPDATE_THRESHOLD_US,

    rejected_scratch: CanonicalCookie      = CanonicalCookie { .. },
    domain_buckets:   i32[256]             = [-1; 256],
    indexed_len:      i64                  = 0,
    index_dirty:      bool                 = false,
    cookies:          CanonicalCookie[>..] = [],
}

checkfree inline fn wing_cookie_internal::cookie_domain_hash(dom: const u8[:]) -> u32 {
    var h: u32 = 2166136261;
    for b in dom {
        let lc = if b >= 'A' && b <= 'Z' { b + 32 } else { b };
        h ^= lc;
        h *= 16777619;
    }
    return h;
}

fn wing_cookie_internal::rebuild_domain_index(jar: cookie::CanonicalCookieJar&) {
    jar.domain_buckets = [-1; 256];
    var i = goose_core::sub_sat_i64(jar.cookies.len, 1);
    while i >= 0 {
        guard i < jar.cookies.len else { break; }
        let slot .= jar.cookies[i];
        let clean, ok = cookie_internal::normalize_match_domain(slot.domain[..]);
        if ok {
            let h = cookie_internal::cookie_domain_hash(clean);
            let bucket = (h & 255) as i64;
            slot.domain_hash = h;
            slot.next_bucket = jar.domain_buckets[bucket];
            jar.domain_buckets[bucket] = i as i32;
        } else {
            slot.domain_hash = 0;
            slot.next_bucket = -1;
        }
        i -= 1;
    }
    jar.indexed_len = jar.cookies.len;
    jar.index_dirty = false;
}

inline fn wing_cookie_internal::ensure_domain_index(jar: cookie::CanonicalCookieJar&) {
    if jar.index_dirty || jar.indexed_len != jar.cookies.len {
        cookie_internal::rebuild_domain_index(jar);
    }
}

// Low-level insert that validates only name/value syntax and global capacity, returning a mutable
// reference for fluent chaining (jar.add("sid", "1").with_domain("example.com")).
// It skips SameSite context, prefix rules, secure-overwrite checks, and per-domain GC; prefer
// set, set_canonical_cookie, or set_cookie_header for untrusted or network cookies.
fn add(jar: CanonicalCookieJar&, name: const u8[:], val: const u8[:]) -> CanonicalCookie& {
    let bad_name = name.len == 0 || !cookie_internal::is_valid_cookie_name(name);
    let bad_val = !cookie_internal::is_valid_cookie_val(val);
    let too_long = goose_core::add_sat_i64(name.len, val.len) > cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN;
    var new_cookie = CanonicalCookie { .. };
    if bad_name || bad_val || too_long || !new_cookie.name.try_set(name) || !new_cookie.value.try_set(val) {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        jar.rejected_scratch = CanonicalCookie { .. };
        return jar.rejected_scratch;
    }
    if jar.max_cookies_global > 0 && jar.cookies.len >= jar.max_cookies_global {
        let now_us = goose_core::mul_sat_i64(core::now().wall_sec, 1000000);
        let _ = cookie_internal::reclaim_for_global_limit(jar, now_us);
        if jar.cookies.len >= jar.max_cookies_global {
            jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
            jar.rejected_scratch = CanonicalCookie { .. };
            return jar.rejected_scratch;
        }
    }
    new_cookie.creation_seq = jar.seq_counter;
    jar.seq_counter = goose_core::add_sat_i64(jar.seq_counter, 1);
    jar.index_dirty = true;
    return jar.cookies.push(new_cookie);
}

// Purges expired cookies across the jar and returns the count removed.
fn purge_expired(jar: CanonicalCookieJar&, now_us: i64) -> i64 {
    let before_count = jar.cookies.len;
    jar.cookies.retain() { !it.is_expired(now_us) };
    let evicted_count = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if evicted_count > 0 { jar.index_dirty = true; }
    jar.evicted_expired_count = goose_core::add_sat_i64(jar.evicted_expired_count, evicted_count);
    return evicted_count;
}

// ---- selective deletion engine ---------------------------------------------

// Filter criteria for selective cookie deletion across time ranges, domains, and partitions.
struct DeletionInfo {
    start_utc:          i64       = 0,
    end_utc:            i64       = 0,
    session_only:       bool      = false,
    domain:             u8[..128] = [],
    name:               u8[..128] = [],
    partition_key:      u8[..256] = [],
    top_frame_site_key: u8[..256] = [],
    purge_non_secure:   bool      = false,
}

fn wing_cookie_internal::cookie_matches_deletion_partition_and_security(
    cookie_val: const cookie::CanonicalCookie&,
    filter:     const cookie::DeletionInfo&,
) -> bool {
    if filter.partition_key.len > 0 && cookie_val.partition_key[..] != filter.partition_key[..] {
        return false;
    }
    if filter.top_frame_site_key.len > 0
        && cookie_val.partition_key[..] != filter.top_frame_site_key[..] {
        return false;
    }
    if filter.purge_non_secure
        && (cookie_val.secure || cookie_val.source_scheme == cookie::SourceScheme.Secure) {
        return false;
    }
    return true;
}

fn wing_cookie_internal::cookie_matches_deletion_filter(
    cookie_val: const cookie::CanonicalCookie&,
    filter:     const cookie::DeletionInfo&,
) -> bool {
    if filter.start_utc > 0 && cookie_val.creation_utc < filter.start_utc { return false; }
    if filter.end_utc > 0 && cookie_val.creation_utc > filter.end_utc { return false; }
    if filter.session_only && cookie_val.persistent { return false; }
    if filter.name.len > 0 && cookie_val.name[..] != filter.name[..] { return false; }
    if filter.domain.len > 0 {
        let clean_filter_domain = filter.domain[..].trim_byte('.');
        let clean_cookie_domain = cookie_val.domain[..].trim_byte('.');
        if !clean_cookie_domain.eq_ascii_fold(clean_filter_domain) { return false; }
    }
    return cookie_internal::cookie_matches_deletion_partition_and_security(cookie_val, filter);
}

// Removes cookies matching every non-zero/non-empty field in filter and returns the deleted count.
// Use delete_all_created_in_time_range for a simple timestamp window or delete_session_cookies
// when clearing non-persistent cookies on browser close.
fn delete_matching(jar: CanonicalCookieJar&, filter: const DeletionInfo&) -> i64 {
    let before_count = jar.cookies.len;
    jar.cookies.retain() { !cookie_internal::cookie_matches_deletion_filter(it, filter) };
    let removed = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if removed > 0 { jar.index_dirty = true; }
    return removed;
}

// Removes cookies with creation_utc in [start_utc, end_utc] (or >= start_utc when end_utc == 0).
fn delete_all_created_in_time_range(jar: CanonicalCookieJar&, start_utc: i64, end_utc: i64) -> i64 {
    let before_count = jar.cookies.len;
    jar.cookies.retain() {
        !(it.creation_utc >= start_utc && (end_utc == 0 || it.creation_utc <= end_utc))
    };
    let removed = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if removed > 0 { jar.index_dirty = true; }
    return removed;
}

// Removes non-persistent session cookies (and optionally non-secure cookies) and returns the count removed.
fn delete_session_cookies(jar: CanonicalCookieJar&, purge_non_secure: bool = false) -> i64 {
    let before_count = jar.cookies.len;
    jar.cookies.retain() {
        if purge_non_secure && (!it.secure && it.source_scheme != SourceScheme.Secure) {
            false
        } else {
            it.persistent
        }
    };
    let removed = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if removed > 0 { jar.index_dirty = true; }
    return removed;
}

// Inserts a pre-built CanonicalCookie through full security validation, collision handling, and GC.
// Derives url_is_secure from cookie_val.secure / source_scheme and uses SameSiteStrict context.
// Use set_canonical_cookie when you need explicit SourceOptions or SameSiteCookieContext, or
// set_cookie_header when starting from a raw Set-Cookie header string.
fn set(jar: CanonicalCookieJar&, cookie_val: const CanonicalCookie&, now_us: i64) -> bool {
    let is_sec = cookie_val.secure || (cookie_val.source_scheme == SourceScheme.Secure);
    return jar.set_canonical_cookie(
        cookie_val,
        SourceOptions { is_http_api: true, url_is_secure: is_sec },
        now_us,
    );
}

fn wing_cookie_internal::is_elapsed_at_least(since_us: i64, now_us: i64, threshold_us: i64) -> bool {
    if threshold_us <= 0 { return true; }
    return now_us >= since_us
        && ((now_us as u64) - (since_us as u64)) >= (threshold_us as u64);
}

fn wing_cookie_internal::is_better_request_cookie(
    jar:       const cookie::CanonicalCookieJar&,
    best_idx:  i64,
    candidate: const cookie::CanonicalCookie&,
) -> bool {
    guard best_idx >= 0 && best_idx < jar.cookies.len else { return true; }
    return cookie_internal::request_cookie_order_less(candidate, jar.cookies[best_idx]);
}

// Returns the value of the highest-precedence cookie named name matching req_url (RFC 6265
// Section 5.4 order), enforcing expiry, Secure, HttpOnly, SameSite, OBC, and partition_key.
// Updates last_access_utc when elapsed >= access_update_threshold_us.
// Use the 2-argument get(jar, name) only for quick lookups ignoring URL/security scoping.
fn get(
    jar:           CanonicalCookieJar&,
    req_url:       const u8[:],
    name:          const u8[:],
    now_us:        i64,
    access:        AccessOptions = AccessOptions { .. },
    partition_key: const u8[:]   = "",
) -> const u8[:] {
    let parsed_url = parse_canonical_cookie_url(req_url);
    guard cookie_internal::is_http_cookie_scheme(parsed_url.scheme[..])
        && parsed_url.host.len > 0 else { return ""; }
    var best_idx: i64 = -1;
    for &cookie_val, idx in jar.cookies {
        if cookie_val.name[..] != name { continue; }
        if !cookie_internal::cookie_matches_request(
            cookie_val,
            parsed_url.host[..], parsed_url.path[..],
            parsed_url.scheme[..], parsed_url.port,
            SourceOptions { is_http_api: true, url_is_secure: parsed_url.is_secure },
            partition_key, access, now_us,
        ) {
            continue;
        }
        if cookie_internal::is_better_request_cookie(jar, best_idx, cookie_val) {
            best_idx = idx;
        }
    }

    guard best_idx >= 0 && best_idx < jar.cookies.len else { return ""; }
    let slot .= jar.cookies[best_idx];
    if cookie_internal::is_elapsed_at_least(slot.last_access_utc, now_us, jar.access_update_threshold_us) {
        slot.last_access_utc = now_us;
    }
    return slot.value[..];
}

// Returns the first cookie value matching name anywhere in jar, ignoring domain, path, expiry,
// SameSite, and partition_key. Intended for tests or diagnostics; use get(jar, req_url, name, ...)
// before attaching cookies to an outgoing request.
fn get(jar: const CanonicalCookieJar&, name: const u8[:]) -> const u8[:] {
    for &cookie_val in jar.cookies {
        if cookie_val.name[..] == name {
            return cookie_val.value[..];
        }
    }
    return "";
}

// ---- ingestion & insertion pipeline ----------------------------------------

fn wing_cookie_internal::insert_fresh_cookie(
    jar: cookie::CanonicalCookieJar&,
    c:   const cookie::CanonicalCookie&,
    now: i64,
) {
    let idx = jar.cookies.len;
    let was_clean = !jar.index_dirty && jar.indexed_len == idx;
    jar.cookies.push(c);
    let slot .= jar.cookies[idx];
    if slot.creation_utc <= 0 { slot.creation_utc = now; }
    if slot.last_update_utc <= 0 { slot.last_update_utc = now; }
    if slot.last_access_utc <= 0 { slot.last_access_utc = now; }
    slot.creation_seq = jar.seq_counter;
    jar.seq_counter = goose_core::add_sat_i64(jar.seq_counter, 1);
    if was_clean {
        let clean, ok = cookie_internal::normalize_match_domain(slot.domain[..]);
        if ok {
            let h = cookie_internal::cookie_domain_hash(clean);
            let bucket = (h & 255) as i64;
            slot.domain_hash = h;
            slot.next_bucket = jar.domain_buckets[bucket];
            jar.domain_buckets[bucket] = idx as i32;
        } else {
            slot.domain_hash = 0;
            slot.next_bucket = -1;
        }
        jar.indexed_len = jar.cookies.len;
    } else {
        jar.index_dirty = true;
    }
}

// Full RFC 6265bis insertion pipeline for a parsed CanonicalCookie: checks prefix rules,
// SameSiteCookieContext (can_set_for_context), HttpOnly/Secure shadowing, overwrites, and
// CHIPS/domain/global quotas.
// Returns false and increments rejected_security_count when a security rule rejects the cookie.
fn set_canonical_cookie(
    jar:        CanonicalCookieJar&,
    new_cookie: const CanonicalCookie&,
    opts:       SourceOptions,
    now_us:     i64,
    samesite_ctx: SameSiteCookieContext = SameSiteCookieContext {
        context_type: SameSiteContextType.SameSiteStrict,
        ..
    },
) -> bool {
    guard validate_security(new_cookie, opts) else {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        return false;
    }
    let inc_opts = InclusionOptions { is_main_frame: true, is_secure_channel: opts.url_is_secure };
    let _, ctx_ok = can_set_for_context(new_cookie, samesite_ctx, inc_opts);
    guard ctx_ok else {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        return false;
    }

    if !opts.is_http_api && cookie_internal::has_httponly_shadowing_collision(jar, new_cookie) {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        return false;
    }

    let collision_idx, found = cookie_internal::find_canonical_cookie_collision_index(jar, new_cookie);
    if found {
        let ok = cookie_internal::handle_cookie_collision(
            jar, new_cookie, collision_idx, opts.url_is_secure, now_us,
        );
        if ok && !new_cookie.is_expired(now_us) {
            var etld_plus_one: u8[..256] = [];
            extract_etld_plus_one(new_cookie.domain[..], etld_plus_one);
            cookie_internal::enforce_post_insertion_quotas(jar, new_cookie, etld_plus_one[..], now_us);
        }
        return ok;
    }

    if new_cookie.is_expired(now_us) {
        jar.evicted_expired_count = goose_core::add_sat_i64(jar.evicted_expired_count, 1);
        return true;
    }

    if cookie_internal::has_secure_shadowing_collision(jar, new_cookie, opts.url_is_secure) {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        return false;
    }

    var etld_plus_one: u8[..256] = [];
    extract_etld_plus_one(new_cookie.domain[..], etld_plus_one);

    cookie_internal::insert_fresh_cookie(jar, new_cookie, now_us);
    cookie_internal::enforce_post_insertion_quotas(jar, new_cookie, etld_plus_one[..], now_us);
    return true;
}

fn wing_cookie_internal::assign_partition_key(
    parsed_cookie: cookie::CanonicalCookie&,
    parsed_url:    const cookie::CanonicalCookieURL&,
    partition_key: const u8[:],
) -> bool {
    if partition_key.len > 0 {
        return parsed_cookie.partition_key.try_set(partition_key);
    }
    if parsed_cookie.partition_key.len > 0 {
        return true;
    }

    let sch = if parsed_url.is_secure { "https" } else { "http" };
    var etld: u8[..256] = [];
    cookie::extract_etld_plus_one(parsed_url.host[..], etld);
    if etld.len == 0 && parsed_cookie.host_only {
        guard cookie::normalize_domain(parsed_url.host[..], etld) else { return false; }
    }
    guard etld.len > 0 else { return false; }

    var committed = false;
    defer if !committed { parsed_cookie.partition_key.clear(); };
    guard parsed_cookie.partition_key.try_set(sch)
        && parsed_cookie.partition_key.try_append("://")
        && parsed_cookie.partition_key.try_append(etld[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a raw Set-Cookie response header for req_url and runs set_canonical_cookie with an
// explicit SameSiteCookieContext (use this when the response arrived on a cross-site navigation or
// subresource fetch).
// Quirk(localhost-secure-cookie): Treats http://localhost as potentially trustworthy for Secure
// cookies and rejects unterminated DQUOTE values (RFC 6265).
fn set_cookie_header(
    jar:            CanonicalCookieJar&,
    req_url:        const u8[:],
    set_cookie_raw: const u8[:],
    now_us:         i64,
    samesite_ctx:   SameSiteCookieContext,
    is_http_api:    bool        = true,
    partition_key:  const u8[:] = "",
) -> bool {
    let parsed_url = parse_canonical_cookie_url(req_url);
    guard cookie_internal::is_http_cookie_scheme(parsed_url.scheme[..])
        && parsed_url.host.len > 0 else { return false; }
    var def_path: u8[..256] = [];
    compute_default_path(parsed_url.path[..], def_path);

    var parsed_cookie, cause, ok = parse_canonical_set_cookie(
        set_cookie_raw, parsed_url.host[..], def_path[..], now_us,
    );
    guard ok else { return false; }

    if parsed_cookie.partitioned {
        guard cookie_internal::assign_partition_key(parsed_cookie, parsed_url, partition_key) else {
            return false;
        }
    }

    cookie_internal::adjust_origin_bound_cookies_on_insert(
        parsed_cookie, parsed_url.host[..], parsed_url.port, parsed_url.is_secure,
    );
    let effective_secure = parsed_url.is_secure || is_trustworthy_non_crypto_host(parsed_url.host[..]);
    return jar.set_canonical_cookie(
        parsed_cookie,
        SourceOptions { is_http_api: is_http_api, url_is_secure: effective_secure },
        now_us,
        samesite_ctx,
    );
}

// Ingests a raw Set-Cookie header directly for a given request URL.
//
// Enforces prefix requirements (__Host-/__Secure-), rejects control characters,
// caps name+value at 4,096 bytes, preserves creation_utc on overwrite, and
// treats loopback endpoints as trustworthy secure contexts.
fn set_cookie_header(
    jar:            CanonicalCookieJar&,
    req_url:        const u8[:],
    set_cookie_raw: const u8[:],
    now_us:         i64,
    is_http_api:    bool        = true,
    partition_key:  const u8[:] = "",
) -> bool {
    let default_ctx = SameSiteCookieContext {
        context_type: SameSiteContextType.SameSiteStrict,
        ..
    };
    return jar.set_cookie_header(
        req_url, set_cookie_raw, now_us, default_ctx, is_http_api, partition_key,
    );
}

// Ingests a raw Set-Cookie header for req_url with an explicit CHIPS partition key.
fn set_cookie_header(
    jar:            CanonicalCookieJar&,
    req_url:        const u8[:],
    set_cookie_raw: const u8[:],
    now_us:         i64,
    partition_key:  const u8[:],
) -> bool {
    return jar.set_cookie_header(req_url, set_cookie_raw, now_us, true, partition_key);
}

// ---- outgoing request routing & serialization ------------------------------

// Formats an outgoing HTTP Cookie header for the specified endpoint into out.
fn build_cookie_header<B>(
    jar:       CanonicalCookieJar&,
    host:      const u8[:],
    path:      const u8[:],
    is_secure: bool,
    now_us:    i64,
    out:       B&,
) {
    var matched_indices: u16[..180] = [];
    jar.get_canonical_cookies_for_request(
        host, path,
        if is_secure { "https" } else { "http" },
        if is_secure { 443 } else { 80 },
        SourceOptions { is_http_api: true, url_is_secure: is_secure },
        "", now_us, matched_indices,
    );
    cookie_internal::format_cookie_header_from_indices(jar, matched_indices[..], out);
}

// Formats an outgoing Cookie header value into out (without the "Cookie: " prefix) for req_url.
// Uses default HTTP API mode and empty partition_key; pass partition_key or call
// build_request_cookie_header for CHIPS or script (is_http_api = false) callers.
// Call encode_cookie_header_to_map to write directly into an http::HeaderMap.
fn build_cookie_header<B>(
    jar:     CanonicalCookieJar&,
    req_url: const u8[:],
    now_us:  i64,
    out:     B&,
) {
    jar.build_cookie_header(req_url, now_us, "", out);
}

// Formats an outgoing HTTP Cookie header for a request URL and partition key into out.
fn build_cookie_header<B>(
    jar:           CanonicalCookieJar&,
    req_url:       const u8[:],
    now_us:        i64,
    partition_key: const u8[:],
    out:           B&,
) {
    jar.build_request_cookie_header(req_url, true, partition_key, now_us, out);
}

// Formats an outgoing Cookie header value for req_url with explicit is_http_api and partition_key.
// Set is_http_api = false when emulating document.cookie so HttpOnly cookies are omitted.
fn build_request_cookie_header<B>(
    jar:           CanonicalCookieJar&,
    req_url:       const u8[:],
    is_http_api:   bool,
    partition_key: const u8[:],
    now_us:        i64,
    out:           B&,
) {
    let f_scheme, f_host, f_path, f_port, f_sec, fast_ok = cookie_internal::try_slice_simple_cookie_url(req_url);
    var matched_indices: u16[..180] = [];
    if fast_ok {
        jar.get_canonical_cookies_for_request(
            f_host, f_path, f_scheme, f_port,
            SourceOptions { is_http_api: is_http_api, url_is_secure: f_sec },
            partition_key, now_us, matched_indices,
        );
        cookie_internal::format_cookie_header_from_indices(jar, matched_indices[..], out);
        return;
    }
    let parsed_url = parse_canonical_cookie_url(req_url);
    guard cookie_internal::is_http_cookie_scheme(parsed_url.scheme[..])
        && parsed_url.host.len > 0 else { return; }
    jar.get_canonical_cookies_for_request(
        parsed_url.host[..],
        parsed_url.path[..],
        parsed_url.scheme[..],
        parsed_url.port,
        SourceOptions { is_http_api: is_http_api, url_is_secure: parsed_url.is_secure },
        partition_key,
        now_us,
        matched_indices,
    );
    cookie_internal::format_cookie_header_from_indices(jar, matched_indices[..], out);
}

// Populates out_indices with matching cookie slot indices for req_url sorted per RFC 6265 Section 5.4.
fn get_canonical_cookies_for_request(
    jar:           CanonicalCookieJar&,
    req_url:       const u8[:],
    is_http_api:   bool,
    partition_key: const u8[:],
    now_us:        i64,
    out_indices:   u16[..180]&,
    access:        AccessOptions = AccessOptions { .. },
) {
    let f_scheme, f_host, f_path, f_port, f_sec, fast_ok = cookie_internal::try_slice_simple_cookie_url(req_url);
    if fast_ok {
        jar.get_canonical_cookies_for_request(
            f_host, f_path, f_scheme, f_port,
            SourceOptions { is_http_api: is_http_api, url_is_secure: f_sec },
            partition_key, now_us, out_indices, access,
        );
        return;
    }
    let parsed_url = parse_canonical_cookie_url(req_url);
    guard cookie_internal::is_http_cookie_scheme(parsed_url.scheme[..])
        && parsed_url.host.len > 0 else {
        out_indices.clear();
        return;
    }
    jar.get_canonical_cookies_for_request(
        parsed_url.host[..],
        parsed_url.path[..],
        parsed_url.scheme[..],
        parsed_url.port,
        SourceOptions { is_http_api: is_http_api, url_is_secure: parsed_url.is_secure },
        partition_key,
        now_us,
        out_indices,
        access,
    );
}

struct wing_cookie_internal::CookieMatchCtx {
    host:             const u8[:]           = "",
    path:             const u8[:]           = "/",
    port:             i32                   = 80,
    source:           cookie::SourceOptions = cookie::SourceOptions { .. },
    partition_key:    const u8[:]           = "",
    access:           cookie::AccessOptions = cookie::AccessOptions { .. },
    now_us:           i64                   = 0,
    scheme_is_https:  bool                  = false,
    host_trustworthy: bool                  = false,
}

inline fn wing_cookie_internal::cookie_matches_request_after_domain(
    c:   const cookie::CanonicalCookie&,
    ctx: const cookie_internal::CookieMatchCtx&,
) -> bool {
    if c.is_expired(ctx.now_us) { return false; }
    if !c.matches_path(ctx.path) { return false; }
    if c.secure && !ctx.source.url_is_secure && !ctx.host_trustworthy { return false; }
    if c.httponly && !ctx.source.is_http_api { return false; }
    if !c.is_sendable_for_samesite(ctx.access, ctx.now_us) { return false; }
    if c.source_scheme == cookie::SourceScheme.Secure && !ctx.scheme_is_https && !ctx.host_trustworthy {
        return false;
    }
    if c.host_only && c.source_port > 0 && ctx.port > 0 && !ctx.host_trustworthy && c.source_port != ctx.port {
        return false;
    }
    if c.partitioned && c.partition_key[..] != ctx.partition_key { return false; }
    return true;
}

fn wing_cookie_internal::collect_bucket_matching_cookies(
    jar:         const cookie::CanonicalCookieJar&,
    suf:         const u8[:],
    is_exact:    bool,
    ctx:         const cookie_internal::CookieMatchCtx&,
    out_indices: u16[..180]&,
) {
    let h = cookie_internal::cookie_domain_hash(suf);
    var cur = jar.domain_buckets[(h & 255) as i64];
    var steps: i64 = 0;
    let max_steps = jar.cookies.len;
    while cur >= 0 && steps < max_steps {
        let idx = cur as i64;
        guard idx >= 0 && idx < jar.cookies.len else { break; }
        let c .= jar.cookies[idx];
        cur = c.next_bucket;
        steps += 1;
        guard c.domain_hash == h && (is_exact || !c.host_only) else { continue; }
        let c_dom, ok_d = cookie_internal::normalize_match_domain(c.domain[..]);
        guard ok_d && c_dom.eq_ascii_fold(suf) else { continue; }
        guard cookie_internal::cookie_matches_request_after_domain(c, ctx) else { continue; }
        guard out_indices.try_push(idx as u16) else { return; }
    }
}

fn wing_cookie_internal::collect_matching_cookie_indices(
    jar:           const cookie::CanonicalCookieJar&,
    host:          const u8[:],
    path:          const u8[:],
    scheme:        const u8[:],
    port:          i32,
    source:        cookie::SourceOptions,
    partition_key: const u8[:],
    now_us:        i64,
    out_indices:   u16[..180]&,
    access:        cookie::AccessOptions = cookie::AccessOptions { .. },
) {
    out_indices.clear();
    guard jar.cookies.len > 0 else { return; }
    if jar.index_dirty || jar.indexed_len != jar.cookies.len {
        for &cookie_val, idx in jar.cookies {
            if !cookie_internal::cookie_matches_request(
                cookie_val, host, path, scheme, port,
                source, partition_key, access, now_us,
            ) {
                continue;
            }
            guard out_indices.try_push(idx as u16) else { break; }
        }
        return;
    }

    let clean_host, ok_h = cookie_internal::normalize_match_domain(host);
    guard ok_h else { return; }
    let host_is_simple = cookie_internal::is_simple_cookie_host(clean_host);
    let host_is_ip = !host_is_simple && url::is_ip_address_literal(clean_host);
    let ctx = cookie_internal::CookieMatchCtx {
        host:             host,
        path:             path,
        port:             port,
        source:           source,
        partition_key:    partition_key,
        access:           access,
        now_us:           now_us,
        scheme_is_https:  scheme.eq_ascii_fold("https"),
        host_trustworthy: cookie::is_trustworthy_non_crypto_host(clean_host),
    };

    cookie_internal::collect_bucket_matching_cookies(jar, clean_host, true, ctx, out_indices);
    guard !host_is_ip else { return; }

    var suf = clean_host;
    while out_indices.len < out_indices.cap {
        let dot = suf.index_of_byte('.');
        guard dot >= 0 && dot < suf.len else { break; }
        let next_off = dot + 1;
        guard next_off > 0 && next_off < suf.len else { break; }
        suf = suf[next_off..];
        if !host_is_simple && url::is_ip_address_literal(suf) { continue; }
        cookie_internal::collect_bucket_matching_cookies(jar, suf, false, ctx, out_indices);
    }
}

// CookieSortOrder selects the comparator when sorting cookie slot indices in jar.
enum wing_cookie_internal::CookieSortOrder {
    // RFC 6265 Section 5.4 send order: longest path first, then earliest creation_utc, then seq.
    RequestOrder,
    // CHIPS eviction order: least recently accessed first (last_access_utc, then creation_seq).
    ChipsLra,
    // Per-domain GC order: non-Secure, non-__Host-, non-HttpOnly, domain-scoped, then ChipsLra.
    DomainGc,
    // Global GC order: non-Secure first, then lowest Priority, then DomainGc tie-breakers.
    GlobalGc,
}

fn wing_cookie_internal::cookie_pair_less_at(
    jar:   const cookie::CanonicalCookieJar&,
    idx_a: i64,
    idx_b: i64,
    order: cookie_internal::CookieSortOrder,
) -> bool {
    guard idx_a >= 0 && idx_a < jar.cookies.len && idx_b >= 0 && idx_b < jar.cookies.len else {
        return false;
    }
    let a .= jar.cookies[idx_a];
    let b .= jar.cookies[idx_b];
    return match order {
        RequestOrder => cookie_internal::request_cookie_order_less(a, b),
        ChipsLra => cookie_internal::chips_lra_candidate_less(a, b),
        DomainGc => cookie_internal::domain_gc_candidate_less(a, b),
        GlobalGc => cookie_internal::global_gc_candidate_less(a, b),
    };
}

fn wing_cookie_internal::stamp_accessed_cookies(jar: cookie::CanonicalCookieJar&, indices: const u16[:], now_us: i64) {
    for raw_idx in indices {
        let idx = raw_idx as i64;
        guard idx >= 0 && idx < jar.cookies.len else { continue; }
        let slot .= jar.cookies[idx];
        if cookie_internal::is_elapsed_at_least(slot.last_access_utc, now_us, jar.access_update_threshold_us) {
            slot.last_access_utc = now_us;
        }
    }
}

fn wing_cookie_internal::insertion_sort_cookie_indices(
    jar:         const cookie::CanonicalCookieJar&,
    out_indices: u16[..180]&,
) {
    for i in 1..out_indices.len {
        let key = out_indices[i];
        var j = i;
        while j > 0 {
            let prev = out_indices[j - 1];
            guard cookie_internal::cookie_pair_less_at(
                jar, key, prev, cookie_internal::CookieSortOrder.RequestOrder,
            ) else {
                break;
            }
            out_indices[j] = prev;
            j -= 1;
        }
        out_indices[j] = key;
    }
}

fn wing_cookie_internal::sort_cookie_indices(jar: const cookie::CanonicalCookieJar&, out_indices: u16[..180]&) {
    let n = out_indices.len;
    guard n > 1 else { return; }
    if n <= 24 {
        cookie_internal::insertion_sort_cookie_indices(jar, out_indices);
        return;
    }
    out_indices.stable_sort() { idx_a, idx_b =>
        cookie_internal::cookie_pair_less_at(
            jar, idx_a as i64, idx_b as i64, cookie_internal::CookieSortOrder.RequestOrder,
        )
    };
}

// Collects matching cookie slot indices sorted by longest path then earliest creation, updating last_access_utc.
fn get_canonical_cookies_for_request(
    jar:           CanonicalCookieJar&,
    host:          const u8[:],
    path:          const u8[:],
    scheme:        const u8[:],
    port:          i32,
    source:        SourceOptions,
    partition_key: const u8[:],
    now_us:        i64,
    out_indices:   u16[..180]&,
    access:        AccessOptions = AccessOptions { .. },
) {
    cookie_internal::ensure_domain_index(jar);
    cookie_internal::collect_matching_cookie_indices(
        jar, host, path, scheme, port, source, partition_key, now_us, out_indices, access,
    );
    cookie_internal::stamp_accessed_cookies(jar, out_indices[..], now_us);
    cookie_internal::sort_cookie_indices(jar, out_indices);
}

// Formats matched cookies directly into headers under the "Cookie" header name (replacing any
// existing Cookie header, or removing it if nothing matches).
// Unlike build_cookie_header, this avoids mutating headers or stamping last_access_utc on overflow.
fn encode_cookie_header_to_map(
    jar:           CanonicalCookieJar&,
    host:          const u8[:],
    path:          const u8[:],
    scheme:        const u8[:],
    port:          i32,
    source:        SourceOptions,
    partition_key: const u8[:],
    now_us:        i64,
    access:        AccessOptions,
    headers:       http::HeaderMap&,
) -> bool {
    cookie_internal::ensure_domain_index(jar);
    var matched_indices: u16[..180] = [];
    cookie_internal::collect_matching_cookie_indices(
        jar, host, path, scheme, port, source, partition_key, now_us, matched_indices, access,
    );
    cookie_internal::sort_cookie_indices(jar, matched_indices);
    if matched_indices.len == 0 {
        let _ = headers.remove_header("Cookie");
        return true;
    }

    var cookie_hdr_val: u8[..8192] = [];
    for raw_idx in matched_indices[..] {
        let idx = raw_idx as i64;
        guard idx >= 0 && idx < jar.cookies.len else { continue; }
        guard cookie_internal::try_append_cookie_pair(
            cookie_hdr_val, jar.cookies[idx], cookie_hdr_val.len > 0,
        ) else {
            return false;
        }
    }
    if cookie_hdr_val.len == 0 {
        let _ = headers.remove_header("Cookie");
        return true;
    }
    guard headers.set_or_replace("Cookie", cookie_hdr_val[..], true) else {
        return false;
    }
    cookie_internal::stamp_accessed_cookies(jar, matched_indices[..], now_us);
    return true;
}

// ---- quotas & garbage collection engine ------------------------------------

fn wing_cookie_internal::garbage_collect_per_domain(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    now_us:        i64,
) -> i64 {
    var domain_count = cookie_internal::count_domain_cookies(jar, etld_plus_one);
    guard domain_count > jar.max_cookies_per_domain else { return 0; }

    var total_evicted: i64 = 0;
    let expired_evicted = cookie_internal::evict_domain_matching(jar, etld_plus_one, now_us, true);
    jar.evicted_expired_count = goose_core::add_sat_i64(jar.evicted_expired_count, expired_evicted);
    total_evicted = goose_core::add_sat_i64(total_evicted, expired_evicted);
    domain_count = goose_core::sub_sat_i64(domain_count, expired_evicted);

    if jar.strict_secure_cookies {
        let non_sec_evicted = cookie_internal::evict_domain_matching(jar, etld_plus_one, 0, false);
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, non_sec_evicted);
        total_evicted = goose_core::add_sat_i64(total_evicted, non_sec_evicted);
        domain_count = goose_core::sub_sat_i64(domain_count, non_sec_evicted);
    }

    guard domain_count > jar.target_cookies_per_domain else { return total_evicted; }

    var need_to_evict = goose_core::sub_sat_i64(domain_count, jar.target_cookies_per_domain);
    var low_excess:  i64 = 0;
    var med_excess:  i64 = 0;
    var high_excess: i64 = 0;
    cookie_internal::calculate_domain_priority_excesses(
        jar, etld_plus_one, low_excess, med_excess, high_excess,
    );

    let prio_evicted = cookie_internal::purge_domain_priority_rounds(
        jar, etld_plus_one, need_to_evict, low_excess, med_excess, high_excess,
    );
    total_evicted = goose_core::add_sat_i64(total_evicted, prio_evicted);

    if need_to_evict > 0 {
        let fallback_evicted = cookie_internal::purge_domain_fallback(jar, etld_plus_one, need_to_evict);
        jar.evicted_domain_count = goose_core::add_sat_i64(jar.evicted_domain_count, fallback_evicted);
        total_evicted = goose_core::add_sat_i64(total_evicted, fallback_evicted);
    }

    return total_evicted;
}

fn wing_cookie_internal::reclaim_for_global_limit(jar: cookie::CanonicalCookieJar&, now_us: i64) -> i64 {
    guard jar.cookies.len >= jar.max_cookies_global else { return 0; }
    var total_evicted = jar.purge_expired(now_us);
    guard jar.cookies.len >= jar.max_cookies_global && jar.target_cookies_global < jar.max_cookies_global else {
        return total_evicted;
    }
    guard jar.cookies.len > jar.target_cookies_global else { return total_evicted; }
    let need_to_evict = goose_core::sub_sat_i64(jar.cookies.len, jar.target_cookies_global);
    var non_immune = cookie_internal::evict_global_non_immune_cookies(jar, need_to_evict, now_us);
    if non_immune == 0 {
        non_immune = cookie_internal::evict_global_lru_fallback_cookies(jar, need_to_evict);
    }
    jar.evicted_global_count = goose_core::add_sat_i64(jar.evicted_global_count, non_immune);
    return goose_core::add_sat_i64(total_evicted, non_immune);
}

// Executes global garbage collection across jar when count exceeds max_cookies_global.
// Cookies accessed within the last 30 days remain immune unless none are older.
fn garbage_collect_global(jar: CanonicalCookieJar&, now_us: i64) -> i64 {
    guard jar.cookies.len > jar.max_cookies_global else { return 0; }

    var total_evicted: i64 = 0;
    let expired_evicted = jar.purge_expired(now_us);
    total_evicted = goose_core::add_sat_i64(total_evicted, expired_evicted);

    guard jar.cookies.len > jar.target_cookies_global else { return total_evicted; }

    let need_to_evict = goose_core::sub_sat_i64(jar.cookies.len, jar.target_cookies_global);
    var non_immune_evicted = cookie_internal::evict_global_non_immune_cookies(jar, need_to_evict, now_us);
    if non_immune_evicted == 0 {
        non_immune_evicted = cookie_internal::evict_global_lru_fallback_cookies(jar, need_to_evict);
    }
    jar.evicted_global_count = goose_core::add_sat_i64(jar.evicted_global_count, non_immune_evicted);
    total_evicted = goose_core::add_sat_i64(total_evicted, non_immune_evicted);

    return total_evicted;
}

fn wing_cookie_internal::retain_without_creation_seqs(jar: cookie::CanonicalCookieJar&, seqs: const i64[:]) -> i64 {
    guard seqs.len > 0 else { return 0; }
    let before_count = jar.cookies.len;
    jar.cookies.retain() { !seqs.contains(it.creation_seq) };
    let removed = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if removed > 0 { jar.index_dirty = true; }
    return removed;
}

fn wing_cookie_internal::collect_chips_eviction_seqs(
    jar:               const cookie::CanonicalCookieJar&,
    candidate_indices: const u16[:],
    max_part_bytes:    i64,
    total_bytes:       i64&,
    rem_count:         i64&,
    to_delete_seqs:    i64[..512]&,
) {
    for raw_idx in candidate_indices {
        if total_bytes <= max_part_bytes && rem_count <= jar.max_cookies_per_domain {
            break;
        }
        let idx = raw_idx as i64;
        guard idx >= 0 && idx < jar.cookies.len else { continue; }
        let candidate_cookie .= jar.cookies[idx];
        total_bytes -= candidate_cookie.payload_size();
        rem_count -= 1;
        guard to_delete_seqs.try_push(candidate_cookie.creation_seq) else { break; }
    }
}

fn wing_cookie_internal::enforce_chips_quota(
    jar:           cookie::CanonicalCookieJar&,
    partition_key: const u8[:],
    etld_plus_one: const u8[:],
    now_us:        i64,
) -> i64 {
    guard partition_key.len > 0 else { return 0; }

    var candidate_indices: u16[..512] = [];
    var total_bytes:       i64        = 0;
    cookie_internal::gather_chips_candidates(
        jar, partition_key, etld_plus_one, candidate_indices, total_bytes,
    );

    var rem_count = candidate_indices.len;
    let max_part_bytes = cookie_internal::K_PER_PARTITION_DOMAIN_MAX_COOKIE_BYTES;
    guard total_bytes > max_part_bytes || rem_count > jar.max_cookies_per_domain else {
        return 0;
    }

    candidate_indices.stable_sort() { idx_a, idx_b =>
        cookie_internal::cookie_pair_less_at(
            jar, idx_a as i64, idx_b as i64, cookie_internal::CookieSortOrder.ChipsLra,
        )
    };

    var to_delete_seqs: i64[..512] = [];
    cookie_internal::collect_chips_eviction_seqs(
        jar, candidate_indices[..], max_part_bytes, total_bytes, rem_count, to_delete_seqs,
    );
    let evicted = cookie_internal::retain_without_creation_seqs(jar, to_delete_seqs[..]);
    jar.evicted_chips_count = goose_core::add_sat_i64(jar.evicted_chips_count, evicted);
    return evicted;
}

// ---- internal implementation helpers ---------------------------------------

fn wing_cookie_internal::collect_candidate_seqs<I>(
    jar:               const cookie::CanonicalCookieJar&,
    candidate_indices: const I[:],
    to_delete_seqs:    i64[..512]&,
) {
    for raw_idx in candidate_indices {
        let idx = raw_idx as i64;
        guard idx >= 0 && idx < jar.cookies.len else { continue; }
        guard to_delete_seqs.try_push(jar.cookies[idx].creation_seq) else { break; }
    }
}

fn wing_cookie_internal::evict_top_creation_seqs<I>(
    jar:   cookie::CanonicalCookieJar&,
    idxs:  const I[:],
    limit: i64,
) -> i64 {
    let evict_count = min(limit, idxs.len);
    guard evict_count > 0 && evict_count <= idxs.len else { return 0; }
    var to_delete_seqs: i64[..512] = [];
    cookie_internal::collect_candidate_seqs(jar, idxs[..evict_count], to_delete_seqs);
    return cookie_internal::retain_without_creation_seqs(jar, to_delete_seqs[..]);
}

fn wing_cookie_internal::sort_and_evict_candidates<I>(
    jar:               cookie::CanonicalCookieJar&,
    candidate_indices: I[:],
    limit:             i64,
    order:             cookie_internal::CookieSortOrder,
) -> i64 {
    guard candidate_indices.len > 0 && limit > 0 else { return 0; }
    candidate_indices.stable_sort() { idx_a, idx_b =>
        cookie_internal::cookie_pair_less_at(jar, idx_a as i64, idx_b as i64, order)
    };
    return cookie_internal::evict_top_creation_seqs(jar, candidate_indices, limit);
}

fn wing_cookie_internal::run_domain_purge_round(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    round_idx:     i64,
    need_to_evict: i64&,
    low_excess:    i64&,
    med_excess:    i64&,
    high_excess:   i64&,
) -> i64 {
    let target_prio, protect_sec, quota_allowed = cookie_internal::resolve_domain_purge_round_params(
        round_idx, need_to_evict, low_excess, med_excess, high_excess,
    );
    guard quota_allowed > 0 else { return 0; }
    let round_evicted = cookie_internal::purge_domain_priority_round(
        jar, etld_plus_one, target_prio, protect_sec, quota_allowed,
    );
    guard round_evicted > 0 else { return 0; }
    cookie_internal::deduct_domain_priority_excess(
        target_prio, round_evicted, low_excess, med_excess, high_excess,
    );
    need_to_evict = goose_core::sub_sat_i64(need_to_evict, round_evicted);
    return round_evicted;
}

fn wing_cookie_internal::purge_domain_priority_rounds(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    need_to_evict: i64&,
    low_excess:    i64&,
    med_excess:    i64&,
    high_excess:   i64&,
) -> i64 {
    var evicted_count: i64 = 0;
    for round_idx in 1..7 {
        if need_to_evict <= 0 { break; }
        evicted_count += cookie_internal::run_domain_purge_round(
            jar, etld_plus_one, round_idx, need_to_evict, low_excess, med_excess, high_excess,
        );
    }
    jar.evicted_domain_count = goose_core::add_sat_i64(jar.evicted_domain_count, evicted_count);
    return evicted_count;
}

fn wing_cookie_internal::enforce_post_insertion_quotas(
    jar:           cookie::CanonicalCookieJar&,
    new_cookie:    const cookie::CanonicalCookie&,
    etld_plus_one: const u8[:],
    now_us:        i64,
) {
    if new_cookie.partition_key.len > 0 {
        let _ = cookie_internal::enforce_chips_quota(
            jar, new_cookie.partition_key[..], etld_plus_one, now_us,
        );
    }
    let _ = cookie_internal::garbage_collect_per_domain(jar, etld_plus_one, now_us);
    let _ = jar.garbage_collect_global(now_us);
}

fn wing_cookie_internal::has_secure_shadowing_collision(
    jar:           const cookie::CanonicalCookieJar&,
    new_cookie:    const cookie::CanonicalCookie&,
    url_is_secure: bool,
) -> bool {
    guard !url_is_secure else { return false; }
    for &existing in jar.cookies {
        if cookie_internal::would_insecure_overwrite_secure(existing, new_cookie, url_is_secure) {
            return true;
        }
    }
    return false;
}

fn wing_cookie_internal::has_httponly_shadowing_collision(
    jar:        const cookie::CanonicalCookieJar&,
    new_cookie: const cookie::CanonicalCookie&,
) -> bool {
    for &existing in jar.cookies {
        if existing.httponly &&
            existing.name[..] == new_cookie.name[..] &&
            existing.partition_key[..] == new_cookie.partition_key[..] &&
            (cookie::domain_match(existing.domain[..], new_cookie.domain[..]) ||
             cookie::domain_match(new_cookie.domain[..], existing.domain[..])) &&
            (cookie::path_match(existing.path[..], new_cookie.path[..]) ||
             cookie::path_match(new_cookie.path[..], existing.path[..])) {
                return true;
            }
    }
    return false;
}

fn wing_cookie_internal::gather_chips_candidates(
    jar:               const cookie::CanonicalCookieJar&,
    partition_key:     const u8[:],
    etld_plus_one:     const u8[:],
    candidate_indices: u16[..512]&,
    total_bytes:       i64&,
) {
    candidate_indices.clear();
    guard partition_key.len > 0 else { return; }
    for &cookie_val, idx in jar.cookies {
        guard cookie_val.partition_key[..] == partition_key
            && cookie_internal::matches_effective_domain(cookie_val, etld_plus_one) else {
            continue;
        }
        total_bytes += cookie_val.payload_size();
        guard candidate_indices.try_push(idx as u16) else { break; }
    }
}

fn wing_cookie_internal::priority_rank(priority_level: cookie::Priority) -> i32 {
    return match priority_level {
        Low => 0,
        Medium => 1,
        High => 2,
        Unknown => 1,
    };
}

fn wing_cookie_internal::matches_effective_domain(c: const cookie::CanonicalCookie&, etld: const u8[:]) -> bool {
    var candidate_etld: u8[..256] = [];
    cookie::extract_etld_plus_one(c.domain[..], candidate_etld);
    return candidate_etld[..].eq_ascii_fold(etld);
}

fn wing_cookie_internal::canonical_cookie_collides(
    existing:         const cookie::CanonicalCookie&,
    new_cookie:       const cookie::CanonicalCookie&,
    clean_new_domain: const u8[:],
) -> bool {
    if existing.name[..] != new_cookie.name[..] { return false; }
    if existing.host_only != new_cookie.host_only { return false; }
    if existing.path[..] != new_cookie.path[..] { return false; }
    if existing.partition_key[..] != new_cookie.partition_key[..] { return false; }
    let secure_upgrades_non_secure = new_cookie.source_scheme == cookie::SourceScheme.Secure
        && existing.source_scheme == cookie::SourceScheme.NonSecure;
    // OBC port isolation applies only to host-only cookies (cookie/policy.goose is_sendable_for_obc).
    let port_match = !new_cookie.host_only
        || secure_upgrades_non_secure
        || existing.source_port == -1 || new_cookie.source_port == -1
        || existing.source_port == new_cookie.source_port;
    let scheme_match = secure_upgrades_non_secure
        || existing.source_scheme == cookie::SourceScheme.Unset
        || new_cookie.source_scheme == cookie::SourceScheme.Unset
        || existing.source_scheme == new_cookie.source_scheme;
    if !port_match || !scheme_match { return false; }
    return existing.domain[..].trim_byte('.').eq_ascii_fold(clean_new_domain);
}

// Finds an existing cookie slot matching `new_cookie`'s tuple key
// `(name, domain, path, host_only, partition_key, scheme[, port])`.
//
// Example:
//   jar contains "sid=1" on example.com "/", new_cookie is "sid=2" on example.com "/"
//   returns: idx = 0, found = true
fn wing_cookie_internal::find_collision_in_bucket(
    jar:              const cookie::CanonicalCookieJar&,
    new_cookie:       const cookie::CanonicalCookie&,
    clean_new_domain: const u8[:],
    norm_dom:         const u8[:],
) -> i64, bool {
    let h = cookie_internal::cookie_domain_hash(norm_dom);
    var cur = jar.domain_buckets[(h & 255) as i64];
    var steps:    i64 = 0;
    var best_idx: i64 = -1;
    let max_steps = jar.cookies.len;
    while cur >= 0 && steps < max_steps {
        let idx = cur as i64;
        guard idx >= 0 && idx < jar.cookies.len else { break; }
        let existing .= jar.cookies[idx];
        cur = existing.next_bucket;
        steps += 1;
        guard existing.domain_hash == h
            && cookie_internal::canonical_cookie_collides(existing, new_cookie, clean_new_domain) else {
            continue;
        }
        if best_idx < 0 || idx < best_idx { best_idx = idx; }
    }
    if best_idx >= 0 { return best_idx, true; }
    return 0, false;
}

fn wing_cookie_internal::find_canonical_cookie_collision_index(
    jar:        const cookie::CanonicalCookieJar&,
    new_cookie: const cookie::CanonicalCookie&,
) -> i64, bool {
    let clean_new_domain = new_cookie.domain[..].trim_byte('.');
    if !jar.index_dirty && jar.indexed_len == jar.cookies.len {
        let norm_dom, ok_n = cookie_internal::normalize_match_domain(new_cookie.domain[..]);
        if ok_n {
            return cookie_internal::find_collision_in_bucket(jar, new_cookie, clean_new_domain, norm_dom);
        }
    }
    for &existing, cookie_idx in jar.cookies {
        if cookie_internal::canonical_cookie_collides(existing, new_cookie, clean_new_domain) {
            return cookie_idx, true;
        }
    }
    return 0, false;
}

fn wing_cookie_internal::would_insecure_overwrite_secure(
    existing:      const cookie::CanonicalCookie&,
    new_cookie:    const cookie::CanonicalCookie&,
    url_is_secure: bool,
) -> bool {
    if !existing.secure || url_is_secure { return false; }
    if existing.name[..] != new_cookie.name[..] { return false; }
    if existing.partition_key[..] != new_cookie.partition_key[..] { return false; }

    let domain_matches = cookie::domain_match(existing.domain[..], new_cookie.domain[..])
        || cookie::domain_match(new_cookie.domain[..], existing.domain[..]);
    guard domain_matches else { return false; }

    return cookie::path_match(new_cookie.path[..], existing.path[..])
        || cookie::path_match(existing.path[..], new_cookie.path[..]);
}

fn wing_cookie_internal::count_domain_priority_buckets(
    jar:  const cookie::CanonicalCookieJar&,
    etld: const u8[:],
) -> i64, i64, i64 {
    var low_count:  i64 = 0;
    var med_count:  i64 = 0;
    var high_count: i64 = 0;
    for &cookie_val in jar.cookies {
        if !cookie_internal::matches_effective_domain(cookie_val, etld) { continue; }
        cookie_internal::count_cookie_priority(cookie_val.priority, low_count, med_count, high_count);
    }
    return low_count, med_count, high_count;
}

fn wing_cookie_internal::count_domain_cookies(jar: const cookie::CanonicalCookieJar&, etld: const u8[:]) -> i64 {
    let low_count, med_count, high_count = cookie_internal::count_domain_priority_buckets(jar, etld);
    return goose_core::add_sat_i64(low_count, goose_core::add_sat_i64(med_count, high_count));
}

fn wing_cookie_internal::domain_gc_candidate_less(
    a: const cookie::CanonicalCookie&,
    b: const cookie::CanonicalCookie&,
) -> bool {
    if a.secure != b.secure {
        return !a.secure;
    }
    let a_host_pfx = a.name[..].starts_with_fold("__host-");
    let b_host_pfx = b.name[..].starts_with_fold("__host-");
    if a_host_pfx != b_host_pfx {
        return !a_host_pfx;
    }
    if a.httponly != b.httponly {
        return !a.httponly;
    }
    if a.host_only != b.host_only {
        return !a.host_only;
    }
    return cookie_internal::chips_lra_candidate_less(a, b);
}

fn wing_cookie_internal::global_gc_candidate_less(
    a: const cookie::CanonicalCookie&,
    b: const cookie::CanonicalCookie&,
) -> bool {
    if a.secure != b.secure {
        return !a.secure;
    }
    if a.priority != b.priority {
        return cookie_internal::priority_rank(a.priority)
            < cookie_internal::priority_rank(b.priority);
    }
    return cookie_internal::domain_gc_candidate_less(a, b);
}

fn wing_cookie_internal::chips_lra_candidate_less(
    a: const cookie::CanonicalCookie&,
    b: const cookie::CanonicalCookie&,
) -> bool {
    if a.last_access_utc != b.last_access_utc {
        return a.last_access_utc < b.last_access_utc;
    }
    return a.creation_seq < b.creation_seq;
}

fn wing_cookie_internal::request_cookie_order_less(
    a: const cookie::CanonicalCookie&,
    b: const cookie::CanonicalCookie&,
) -> bool {
    if a.path.len != b.path.len {
        return a.path.len > b.path.len;
    }
    if a.creation_utc != b.creation_utc {
        return a.creation_utc < b.creation_utc;
    }
    return a.creation_seq < b.creation_seq;
}

fn wing_cookie_internal::evict_domain_matching(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    now_us:        i64,
    expired_only:  bool,
) -> i64 {
    let before_count = jar.cookies.len;
    var write_idx: i64 = 0;
    for read_idx in jar.cookies.len {
        guard read_idx < jar.cookies.len else { break; }
        let c .= jar.cookies[read_idx];
        let evict = cookie_internal::matches_effective_domain(c, etld_plus_one)
            && (if expired_only { c.is_expired(now_us) } else { !c.secure });
        if !evict {
            if write_idx >= 0 && write_idx < read_idx && read_idx < jar.cookies.len {
                jar.cookies[write_idx] = jar.cookies[read_idx];
            }
            write_idx += 1;
        }
    }
    jar.cookies.resize(write_idx);
    let evicted = before_count - jar.cookies.len;
    if evicted > 0 { jar.index_dirty = true; }
    return evicted;
}

inline fn wing_cookie_internal::count_cookie_priority(
    prio: cookie::Priority,
    low:  i64&,
    med:  i64&,
    high: i64&,
) {
    match prio {
        Low => { low = goose_core::add_sat_i64(low, 1); },
        High => { high = goose_core::add_sat_i64(high, 1); },
        _ => { med = goose_core::add_sat_i64(med, 1); },
    };
}

fn wing_cookie_internal::calculate_domain_priority_excesses(
    jar:           const cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    low_excess:    i64&,
    med_excess:    i64&,
    high_excess:   i64&,
) {
    let low_count, med_count, high_count = cookie_internal::count_domain_priority_buckets(jar, etld_plus_one);
    low_excess = max(0, goose_core::sub_sat_i64(low_count, jar.quota_low));
    med_excess = max(0, goose_core::sub_sat_i64(med_count, jar.quota_medium));
    high_excess = max(0, goose_core::sub_sat_i64(high_count, jar.quota_high));
}

fn wing_cookie_internal::resolve_domain_purge_round_params(
    round_idx:     i64,
    need_to_evict: i64,
    low_excess:    i64,
    med_excess:    i64,
    high_excess:   i64,
) -> cookie::Priority, bool, i64 {
    let protect_sec = round_idx <= 3;
    if round_idx == 1 || round_idx == 4 {
        return cookie::Priority.Low, protect_sec, min(need_to_evict, low_excess);
    }
    if round_idx == 2 || round_idx == 5 {
        return cookie::Priority.Medium, protect_sec, min(need_to_evict, med_excess);
    }
    return cookie::Priority.High, protect_sec, min(need_to_evict, high_excess);
}

fn wing_cookie_internal::purge_domain_priority_round(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    target_prio:   cookie::Priority,
    protect_sec:   bool,
    quota_allowed: i64,
) -> i64 {
    var candidate_indices: u16[..512] = [];
    for &cookie_val, idx in jar.cookies {
        guard cookie_val.priority == target_prio else { continue; }
        guard !protect_sec || !cookie_val.secure else { continue; }
        guard cookie_internal::matches_effective_domain(cookie_val, etld_plus_one) else { continue; }
        guard candidate_indices.try_push(idx as u16) else { break; }
    }
    return cookie_internal::sort_and_evict_candidates(
        jar, candidate_indices[..], quota_allowed, cookie_internal::CookieSortOrder.DomainGc,
    );
}

fn wing_cookie_internal::deduct_domain_priority_excess(
    target_prio:   cookie::Priority,
    evicted_count: i64,
    low_excess:    i64&,
    med_excess:    i64&,
    high_excess:   i64&,
) {
    match target_prio {
        Low => { low_excess = goose_core::sub_sat_i64(low_excess, evicted_count); },
        Medium => { med_excess = goose_core::sub_sat_i64(med_excess, evicted_count); },
        _ => { high_excess = goose_core::sub_sat_i64(high_excess, evicted_count); },
    };
}

fn wing_cookie_internal::purge_domain_fallback(
    jar:           cookie::CanonicalCookieJar&,
    etld_plus_one: const u8[:],
    need_to_evict: i64,
) -> i64 {
    var candidate_indices: u16[..512] = [];
    for &cookie_val, idx in jar.cookies {
        if cookie_internal::matches_effective_domain(cookie_val, etld_plus_one) {
            guard candidate_indices.try_push(idx as u16) else { break; }
        }
    }
    return cookie_internal::sort_and_evict_candidates(
        jar, candidate_indices[..], need_to_evict, cookie_internal::CookieSortOrder.GlobalGc,
    );
}

fn wing_cookie_internal::evict_global_non_immune_cookies(
    jar:           cookie::CanonicalCookieJar&,
    need_to_evict: i64,
    now_us:        i64,
) -> i64 {
    var candidate_indices: i32[..3400] = [];
    for &cookie_val, idx in jar.cookies {
        if cookie_internal::is_elapsed_at_least(
            cookie_val.last_access_utc, now_us, cookie_internal::K_SAFE_FROM_GLOBAL_PURGE_US,
        ) {
            guard candidate_indices.try_push(idx as i32) else { break; }
        }
    }
    return cookie_internal::sort_and_evict_candidates(
        jar, candidate_indices[..], need_to_evict, cookie_internal::CookieSortOrder.GlobalGc,
    );
}

fn wing_cookie_internal::evict_global_lru_fallback_cookies(jar: cookie::CanonicalCookieJar&, limit: i64) -> i64 {
    guard limit > 0 else { return 0; }
    var candidate_indices: i32[..3400] = [];
    for &cookie_val, idx in jar.cookies {
        if !cookie_val.secure {
            guard candidate_indices.try_push(idx as i32) else { break; }
        }
    }
    if candidate_indices.len < limit && jar.cookies.len >= cookie_internal::K_MAX_COOKIES {
        for &cookie_val, idx in jar.cookies {
            if cookie_val.secure {
                guard candidate_indices.try_push(idx as i32) else { break; }
            }
        }
    }
    return cookie_internal::sort_and_evict_candidates(
        jar, candidate_indices[..], limit, cookie_internal::CookieSortOrder.GlobalGc,
    );
}

fn wing_cookie_internal::has_colliding_secure_overwrite(
    jar:              const cookie::CanonicalCookieJar&,
    new_cookie:       const cookie::CanonicalCookie&,
    clean_new_domain: const u8[:],
    start_idx:        i64,
    url_is_secure:    bool,
) -> bool {
    guard !url_is_secure && start_idx >= 0 && start_idx < jar.cookies.len else { return false; }
    for idx in start_idx..jar.cookies.len {
        guard idx >= 0 && idx < jar.cookies.len else { break; }
        let existing .= jar.cookies[idx];
        if cookie_internal::canonical_cookie_collides(existing, new_cookie, clean_new_domain)
            && cookie_internal::would_insecure_overwrite_secure(existing, new_cookie, url_is_secure) {
            return true;
        }
    }
    return false;
}

fn wing_cookie_internal::remove_colliding_cookies_from(
    jar:              cookie::CanonicalCookieJar&,
    new_cookie:       const cookie::CanonicalCookie&,
    clean_new_domain: const u8[:],
    start_idx:        i64,
) -> i64 {
    guard start_idx >= 0 && start_idx < jar.cookies.len else { return 0; }
    let before_count = jar.cookies.len;
    var write_idx = start_idx;
    for read_idx in start_idx..jar.cookies.len {
        guard read_idx >= 0 && read_idx < jar.cookies.len else { break; }
        let existing .= jar.cookies[read_idx];
        if cookie_internal::canonical_cookie_collides(existing, new_cookie, clean_new_domain) {
            continue;
        }
        if write_idx >= 0 && write_idx < read_idx && read_idx < jar.cookies.len {
            jar.cookies[write_idx] = jar.cookies[read_idx];
        }
        write_idx += 1;
    }
    jar.cookies.resize(write_idx);
    let removed = goose_core::sub_sat_i64(before_count, jar.cookies.len);
    if removed > 0 { jar.index_dirty = true; }
    return removed;
}

fn wing_cookie_internal::overwrite_collision_slot(
    jar:           cookie::CanonicalCookieJar&,
    collision_idx: i64,
    new_cookie:    const cookie::CanonicalCookie&,
    now_us:        i64,
) -> bool {
    guard collision_idx >= 0 && collision_idx < jar.cookies.len else { return false; }
    let clean_new_domain = new_cookie.domain[..].trim_byte('.');
    if new_cookie.is_expired(now_us) {
        let removed = cookie_internal::remove_colliding_cookies_from(
            jar, new_cookie, clean_new_domain, collision_idx,
        );
        jar.evicted_expired_count = goose_core::add_sat_i64(jar.evicted_expired_count, removed);
        jar.overwritten_count = goose_core::add_sat_i64(jar.overwritten_count, removed);
        jar.expired_overwrite_count = goose_core::add_sat_i64(jar.expired_overwrite_count, removed);
        return true;
    }

    let orig_creation_utc = jar.cookies[collision_idx].creation_utc;
    let orig_creation_seq = jar.cookies[collision_idx].creation_seq;
    jar.cookies[collision_idx] = new_cookie;
    jar.cookies[collision_idx].creation_utc = orig_creation_utc;
    jar.cookies[collision_idx].creation_seq = orig_creation_seq;
    jar.cookies[collision_idx].last_update_utc = now_us;
    jar.cookies[collision_idx].last_access_utc = now_us;
    jar.index_dirty = true;
    let extra_removed = cookie_internal::remove_colliding_cookies_from(
        jar, new_cookie, clean_new_domain, goose_core::add_sat_i64(collision_idx, 1),
    );
    let total_overwritten = goose_core::add_sat_i64(1, extra_removed);
    jar.overwritten_count = goose_core::add_sat_i64(jar.overwritten_count, total_overwritten);
    return true;
}

fn wing_cookie_internal::handle_cookie_collision(
    jar:           cookie::CanonicalCookieJar&,
    new_cookie:    const cookie::CanonicalCookie&,
    collision_idx: i64,
    url_is_secure: bool,
    now_us:        i64,
) -> bool {
    guard collision_idx >= 0 && collision_idx < jar.cookies.len else { return false; }
    let clean_new_domain = new_cookie.domain[..].trim_byte('.');
    if cookie_internal::has_colliding_secure_overwrite(
        jar, new_cookie, clean_new_domain, collision_idx, url_is_secure,
    ) {
        jar.rejected_security_count = goose_core::add_sat_i64(jar.rejected_security_count, 1);
        return false;
    }
    return cookie_internal::overwrite_collision_slot(jar, collision_idx, new_cookie, now_us);
}

fn wing_cookie_internal::cookie_matches_request(
    cookie_val:    const cookie::CanonicalCookie&,
    host:          const u8[:],
    path:          const u8[:],
    scheme:        const u8[:],
    port:          i32,
    source:        cookie::SourceOptions,
    partition_key: const u8[:],
    access:        cookie::AccessOptions,
    now_us:        i64,
) -> bool {
    if cookie_val.is_expired(now_us) { return false; }
    if !cookie_val.matches_domain(host) { return false; }
    if !cookie_val.matches_path(path) { return false; }
    if cookie_val.secure && !source.url_is_secure && !cookie::is_trustworthy_non_crypto_host(host) {
        return false;
    }
    if cookie_val.httponly && !source.is_http_api { return false; }
    if !cookie_val.is_sendable_for_samesite(access, now_us) { return false; }
    if !cookie_internal::is_sendable_for_obc(cookie_val, scheme, port, host) { return false; }
    if cookie_val.partitioned && cookie_val.partition_key[..] != partition_key { return false; }
    return true;
}
