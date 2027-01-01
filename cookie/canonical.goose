// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Canonical cookie data structure and serialization (RFC 6265bis, CHIPS).
// ============================================================================
// Canonical Cookie Model & Delta Jar (cookie/canonical.goose, RFC 6265bis)
// ----------------------------------------------------------------------------
//   CanonicalCookie (name/value/domain/path/timestamps/SameSite/CHIPS flags)
//     -> builder helpers (with_*) -> matches_domain / matches_path / format
//   ServerCookieDeltaJar -> add_original / add / remove -> flush_deltas
//
// Usage:
//   var c = cookie::new_canonical_cookie("sid", "abc");
//   let _ = c.with_domain("example.com").with_secure(true);
// ============================================================================
namespace wing_cookie;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .limits;
import .constants;
import .policy;
import http.headers;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;
namespace http = wing_http;

// AccessOptions describes the outgoing request when deciding whether a cookie may be sent
// (is_sendable_for_samesite, jar.get, get_canonical_cookies_for_request).
// Compare with SourceOptions (who is setting/reading: HTTP vs JS, secure origin) and
// InclusionOptions (frame and channel flags for can_set_for_context).
struct AccessOptions {
    is_same_site:            bool = true,
    is_top_level_navigation: bool = true,
    is_safe_method:          bool = true,
    had_cross_site_hop:      bool = false,
}

// SourceOptions describes the API and origin performing a cookie insert or security check.
// Set is_http_api = false for document.cookie / script callers so HttpOnly cookies and
// __Http-/__Host-Http- prefixes are blocked.
struct SourceOptions {
    is_http_api:   bool = true,
    url_is_secure: bool = true,
}

// InclusionOptions describes the frame and transport security of a Set-Cookie response context
// passed to can_set_for_context.
struct InclusionOptions {
    is_main_frame:     bool = true,
    is_secure_channel: bool = true,
}

// Represents a validated HTTP cookie in memory or persistent storage.
struct CanonicalCookie {
    name:            u8[..256]    = [],
    value:           u8[..4096]   = [],
    encrypted_value: u8[..256]    = [],
    domain:          u8[..256]    = [],
    path:            u8[..1024]   = "/",
    creation_utc:    i64          = 0,  // Microsecond UTC timestamp (immutable across overwrites)
    last_access_utc: i64          = 0,  // Microsecond UTC timestamp (Least Recently Accessed key)
    last_update_utc: i64          = 0,  // Microsecond UTC timestamp
    expires_utc:     i64          = 0,  // Microsecond UTC timestamp (capped at 400 days)
    partition_key:   u8[..256]    = [],  // Scheme + eTLD+1 (CHIPS top frame site key)
    source_port:     i32          = -1,  // 1..65535 or -1 (unset/unknown)
    host_only:       bool         = true,
    has_domain_attr: bool         = false,
    has_path_attr:   bool         = false,
    persistent:      bool         = false, // True if Max-Age or Expires was specified
    secure:          bool         = false,
    httponly:        bool         = false,
    partitioned:     bool         = false,
    same_site:       SameSite     = SameSite.Default,
    priority:        Priority     = Priority.Medium,
    source_scheme:   SourceScheme = SourceScheme.Unset,
    creation_seq:    i64          = 0,
    domain_hash:     u32          = 0,
    next_bucket:     i32          = -1,
}

// Constructs a CanonicalCookie, verifying that name and value do not exceed
// 4096 bytes and contain no prohibited octets or control characters (RFC 6265 Section 4.1.1).
fn new_canonical_cookie(name: const u8[:], val: const u8[:]) -> CanonicalCookie {
    var new_cookie = CanonicalCookie { .. };
    guard cookie_internal::is_valid_cookie_pair(name, val) else { return new_cookie; }
    var committed = false;
    defer if !committed {
        new_cookie.name.clear();
        new_cookie.value.clear();
    };
    guard new_cookie.name.try_set(name) && new_cookie.value.try_set(val) else {
        return new_cookie;
    }
    committed = true;
    return new_cookie;
}

// ---- lifecycle & expiration predicates -------------------------------------

// Evaluates whether a cookie is expired relative to microsecond timestamp now_us.
// Session cookies (persistent == false) never expire automatically by time.
// Persistent cookies expire if expires_utc <= now_us or expires_utc <= 0.
fn is_expired(cookie_val: const CanonicalCookie&, now_us: i64) -> bool {
    if !cookie_val.persistent { return false; }
    if cookie_val.expires_utc <= 0 { return true; }
    return cookie_val.expires_utc <= now_us;
}

// Whether a cookie with default SameSite is within the 2-minute window allowing
// unsafe top-level navigations (RFC 6265bis Lax-allowing-unsafe).
fn wing_cookie_internal::is_in_lax_allowing_unsafe_window(
    cookie_val: const cookie::CanonicalCookie&,
    now_us:     i64,
) -> bool {
    if cookie_val.same_site != cookie::SameSite.Default &&
        cookie_val.same_site != cookie::SameSite.Unknown {
        return false;
    }
    let elapsed_us = goose_core::sub_sat_i64(now_us, cookie_val.creation_utc);
    return elapsed_us >= 0 && elapsed_us <= cookie_internal::K_LAX_ALLOWING_UNSAFE_WINDOW_US;
}

// Combined size of name and value in bytes (RFC 6265bis Section 5.5).
fn payload_size(cookie_val: const CanonicalCookie&) -> i64 {
    return goose_core::add_sat_i64(cookie_val.name.len, cookie_val.value.len);
}

// ---- fluent in-place builder methods (ufcs) --------------------------------

fn wing_cookie_internal::set_normalized_domain(
    cookie_ref:   cookie::CanonicalCookie&,
    clean_domain: const u8[:],
    host_only:    bool,
) -> bool {
    if !goose_core::is_pure_ascii(clean_domain) {
        var ace_buf: u8[..256] = [];
        guard url::punycode_encode_domain(clean_domain, ace_buf)
            && cookie_internal::is_valid_domain_attr(ace_buf[..])
            && cookie_ref.domain.try_set(ace_buf[..]) else {
            return false;
        }
        cookie_ref.host_only = host_only;
        return true;
    }
    guard cookie_internal::is_valid_domain_attr(clean_domain)
        && cookie_ref.domain.try_set(clean_domain) else {
        return false;
    }
    to_lower(cookie_ref.domain[..]);
    cookie_ref.host_only = host_only;
    return true;
}

// Replaces the cookie value in-place and returns cookie_ref for chaining.
fn with_value(cookie_ref: CanonicalCookie&, val: const u8[:]) -> CanonicalCookie& {
    guard cookie_internal::is_valid_cookie_pair(cookie_ref.name[..], val) else {
        return cookie_ref;
    }
    let _ = cookie_ref.value.try_set(val);
    return cookie_ref;
}

// Sets the Domain attribute in-place, stripping any leading dot (RFC 6265 Section 5.2.3).
// Defaults to host_only = false so the cookie also matches subdomains (for example,
// Domain=example.com matches api.example.com). Use with_host when the cookie must stay bound
// to the exact host.
fn with_domain(cookie_ref: CanonicalCookie&, domain_val: const u8[:], host_only: bool = false) -> CanonicalCookie& {
    let clean_domain, has_lead_dot = domain_val.strip_prefix(".");
    let is_host = if has_lead_dot { false } else { host_only };
    if cookie_internal::set_normalized_domain(cookie_ref, clean_domain, is_host) {
        cookie_ref.has_domain_attr = true;
    }
    return cookie_ref;
}

// Configures the cookie as host-only (host_only = true) for host_val (RFC 6265 Section 5.3).
// Unlike with_domain, subdomains do not receive this cookie. Servers get this behavior when they
// omit the Domain attribute in Set-Cookie.
fn with_host(cookie_ref: CanonicalCookie&, host_val: const u8[:]) -> CanonicalCookie& {
    let clean, _ = host_val.strip_prefix(".");
    let _ = cookie_internal::set_normalized_domain(cookie_ref, clean, true);
    return cookie_ref;
}

// Sets the cookie Path attribute in-place.
fn with_path(cookie_ref: CanonicalCookie&, path_val: const u8[:]) -> CanonicalCookie& {
    guard path_val.len > 0 && path_val[0] == '/'
        && !cookie_internal::has_prohibited_ctl(path_val)
        && !path_val.contains_byte(';') else {
        return cookie_ref;
    }
    guard cookie_ref.path.try_set(path_val) else { return cookie_ref; }
    cookie_ref.has_path_attr = true;
    return cookie_ref;
}

// Sets the Secure attribute and defaults unset source_scheme to Secure.
fn with_secure(cookie_ref: CanonicalCookie&, is_secure: bool = true) -> CanonicalCookie& {
    cookie_ref.secure = is_secure;
    if is_secure && cookie_ref.source_scheme == SourceScheme.Unset {
        cookie_ref.source_scheme = SourceScheme.Secure;
    }
    return cookie_ref;
}

// Sets the HttpOnly attribute in-place.
fn with_http_only(cookie_ref: CanonicalCookie&, is_http_only: bool = true) -> CanonicalCookie& {
    cookie_ref.httponly = is_http_only;
    return cookie_ref;
}

// Sets the SameSite enforcement mode in-place.
fn with_same_site(cookie_ref: CanonicalCookie&, same_site_mode: SameSite) -> CanonicalCookie& {
    cookie_ref.same_site = same_site_mode;
    return cookie_ref;
}

// Sets the eviction priority tier in-place.
fn with_priority(cookie_ref: CanonicalCookie&, priority_level: Priority) -> CanonicalCookie& {
    cookie_ref.priority = priority_level;
    return cookie_ref;
}

// Sets the CHIPS top-frame partition key and updates the Partitioned flag.
fn with_partition_key(cookie_ref: CanonicalCookie&, key: const u8[:]) -> CanonicalCookie& {
    guard cookie_ref.partition_key.try_set(key) else { return cookie_ref; }
    cookie_ref.partitioned = (key.len > 0);
    return cookie_ref;
}

// Sets expiration from a relative Max-Age duration in seconds and marks the cookie persistent.
// Values <= 0 expire immediately (expires_utc = 0, serialized as Max-Age=0); positive values are
// capped at 400 days per RFC 6265bis Section 5.5 and stored only as an absolute expires_utc.
// Emitting a relative Max-Age= for positive expirations (to avoid clock skew) requires
// format_with_now; format and flush_deltas have no now_us and serialize positive values as Expires=.
//
// RFC 6265 Section 5.2.2: The Max-Age Attribute - If delta-seconds is <= 0,
// let expiry-time be the earliest representable date and time.
fn with_max_age_seconds(cookie_ref: CanonicalCookie&, seconds: i64, now_us: i64) -> CanonicalCookie& {
    cookie_ref.persistent = true;
    if seconds <= 0 {
        cookie_ref.expires_utc = 0;
        return cookie_ref;
    }
    let capped_sec = min(seconds, cookie_internal::K_MAX_COOKIE_AGE_SEC);
    let delta_us = goose_core::mul_sat_i64(capped_sec, 1000000);
    cookie_ref.expires_utc = goose_core::add_sat_i64(now_us, delta_us);
    return cookie_ref;
}

// Sets an explicit microsecond UTC expiration timestamp and marks the cookie persistent.
// Use with_max_age_seconds when you have a relative TTL; use this when copying a stored timestamp
// from persistence or a parsed Expires header.
fn with_expires_utc(cookie_ref: CanonicalCookie&, expires_us: i64) -> CanonicalCookie& {
    cookie_ref.expires_utc = expires_us;
    cookie_ref.persistent = true;
    return cookie_ref;
}

// Sets the origin-bound source scheme and port in-place.
fn with_source(cookie_ref: CanonicalCookie&, scheme: SourceScheme, port: i32) -> CanonicalCookie& {
    cookie_ref.source_scheme = scheme;
    cookie_ref.source_port = port;
    return cookie_ref;
}

// ---- matching & routing predicates (ufcs) --------------------------------

// Whether host matches the cookie's host-only or domain-scoped rule (RFC 6265 Section 5.1.3 & RFC 6055).
// Defense(cookie-fqdn-dot): Does not fold trailing-dot FQDNs in host-only matching to prevent
// cross-origin leakage (RFC 6055).
fn matches_domain(cookie_val: const CanonicalCookie&, host: const u8[:]) -> bool {
    let clean_host, ok_h = cookie_internal::normalize_match_domain(host);
    let clean_domain, ok_d = cookie_internal::normalize_match_domain(cookie_val.domain[..]);
    guard ok_h && ok_d else { return false; }

    // RFC 6265 Section 5.1.3: If either host or cookie domain is an IP address,
    // domain-matching cannot be used; exact equality is required.
    if url::is_ip_address_literal(clean_host) || url::is_ip_address_literal(clean_domain) {
        return clean_domain.eq_ascii_fold(clean_host);
    }

    if cookie_val.host_only {
        return clean_domain.eq_ascii_fold(clean_host);
    }
    return domain_match(clean_host, clean_domain);
}

// Whether req_path matches the cookie's Path attribute (RFC 6265 Section 5.1.4).
fn matches_path(cookie_val: const CanonicalCookie&, req_path: const u8[:]) -> bool {
    return path_match(req_path, cookie_val.path[..]);
}

// ---- unique key formatting & serialization --------------------------------

inline fn wing_cookie_internal::is_serializable_cookie(cookie_val: const cookie::CanonicalCookie&) -> bool {
    let cname = cookie_val.name[..];
    let cval = cookie_val.value[..];
    guard cookie_internal::is_valid_cookie_name(cname)
        && cookie_internal::is_valid_cookie_val(cval) else {
        return false;
    }
    if cname.len == 0 && cval.contains_byte('=') {
        return false;
    }
    if !cookie_val.host_only && cookie_val.domain.len > 0 {
        guard cookie_internal::is_valid_domain_attr(cookie_val.domain[..]) else { return false; }
    }
    if cookie_val.path.len > 0 {
        guard !cookie_internal::has_prohibited_ctl(cookie_val.path[..])
            && !cookie_val.path[..].contains_byte(';') else {
            return false;
        }
    }
    return true;
}

inline fn wing_cookie_internal::try_format_bool_flags<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    return (!cookie_val.secure || out.try_append("; Secure"))
        && (!cookie_val.httponly || out.try_append("; HttpOnly"))
        && (!cookie_val.partitioned || out.try_append("; Partitioned"));
}

inline fn wing_cookie_internal::try_format_enum_attrs<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    if cookie_val.same_site != cookie::SameSite.Default &&
        cookie_val.same_site != cookie::SameSite.Unknown {
        guard out.try_append("; SameSite=") &&
            out.try_append(cookie_internal::same_site_to_string(cookie_val.same_site)) else {
            return false;
        }
    }
    if cookie_val.priority != cookie::Priority.Medium &&
        cookie_val.priority != cookie::Priority.Unknown {
        guard out.try_append("; Priority=") &&
            out.try_append(cookie_internal::priority_to_string(cookie_val.priority)) else {
            return false;
        }
    }
    if cookie_val.persistent {
        if cookie_val.expires_utc <= 0 {
            guard out.try_append("; Max-Age=0") else { return false; }
        } else {
            var exp_buf: u8[..64] = [];
            let exp_time = core::Time {
                wall_sec:  min(cookie_val.expires_utc / 1000000, 253402300799),
                nsec:      0,
                tz_offset: 0,
            };
            core::format_http(exp_buf, exp_time);
            guard out.try_append("; Expires=") && out.try_append(exp_buf[..]) else {
                return false;
            }
        }
    }
    return true;
}

// Serializes cookie into a Set-Cookie header string with bounded-buffer rollback.
fn wing_cookie_internal::try_format_cookie<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    guard cookie_internal::is_serializable_cookie(cookie_val) else {
        return false;
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    if cookie_val.name.len > 0 {
        guard out.try_append(cookie_val.name[..]) && out.try_push('=' as u8) else { return false; }
    }
    guard out.try_append(cookie_val.value[..]) else { return false; }

    if !cookie_val.host_only && cookie_val.domain.len > 0 {
        guard out.try_append("; Domain=") && out.try_append(cookie_val.domain[..]) else { return false; }
    }
    if cookie_val.path.len > 0 {
        guard out.try_append("; Path=") && out.try_append(cookie_val.path[..]) else { return false; }
    }
    guard cookie_internal::try_format_bool_flags(cookie_val, out) &&
        cookie_internal::try_format_enum_attrs(cookie_val, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Serializes cookie into a Set-Cookie header value (for example, "sid=abc; Path=/; Secure").
// For persistent cookies with expires_utc > 0 this emits Expires=; use format_with_now if you also
// want a relative Max-Age= attribute computed against the current time.
fn format<B>(cookie_val: const CanonicalCookie&, out: B&) {
    let _ = cookie_internal::try_format_cookie(cookie_val, out);
}

// Serializes cookie into a Set-Cookie header value, adding Max-Age= relative to now_us alongside
// Expires= for persistent cookies with expires_utc > 0. Returns false and rolls back out if
// validation or capacity checks fail. Use format when you do not have a current timestamp.
fn format_with_now<B>(cookie_val: const CanonicalCookie&, now_us: i64, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard cookie_internal::try_format_cookie(cookie_val, out) else { return false; }
    if cookie_val.persistent && cookie_val.expires_utc > 0 {
        let rem_us = goose_core::sub_sat_i64(cookie_val.expires_utc, now_us);
        let max_age_s = if rem_us > 0 { max(rem_us / 1000000, 1) } else { 0 };
        var age_buf: u8[..32] = [];
        max_age_s.format_i64_dec(age_buf);
        guard out.try_append("; Max-Age=") && out.try_append(age_buf[..]) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Converts `c` into a removal cookie in-place (clears value, marks persistent, and sets expires_utc = 0)
// so `format` emits `name=; Path=...; Max-Age=0`.
fn wing_cookie_internal::make_removal(c: cookie::CanonicalCookie&) {
    c.value.clear();
    c.persistent = true;
    c.expires_utc = 0;
}

const wing_cookie_internal::COOKIE_DELTA_ORIGINAL: u8 = 0;
const wing_cookie_internal::COOKIE_DELTA_ADDED: u8 = 1;
const wing_cookie_internal::COOKIE_DELTA_REMOVED: u8 = 2;

// ServerCookieDeltaJar tracks per-cookie states for a single HTTP server request-response cycle.
// Seed it with cookies from the incoming Cookie header via add_original, mutate with add/remove,
// then call flush_deltas to emit Set-Cookie headers for entries marked ADDED or REMOVED.
//
// It tracks state flags rather than diffing values: calling add on an unchanged original cookie
// marks it ADDED (and emits Set-Cookie), and calling remove after add drops the entry without
// keeping a REMOVED tombstone (so flush_deltas emits no Max-Age=0 deletion for that cookie).
//
// For a browser/client-side store with PSL rules, SameSite filtering, and GC, use
// CanonicalCookieJar (engine.goose) instead.
struct ServerCookieDeltaJar {
    cookies: CanonicalCookie[..64] = [],
    states:  u8[..64]              = [],
}

fn wing_cookie_internal::find_delta_cookie_idx(jar: const cookie::ServerCookieDeltaJar&, name: const u8[:]) -> i64 {
    for &c, idx in jar.cookies {
        if c.name[..] == name { return idx; }
    }
    return -1;
}

fn wing_cookie_internal::set_delta_cookie(
    jar:   cookie::ServerCookieDeltaJar&,
    c:     cookie::CanonicalCookie,
    state: u8,
) -> bool {
    let idx = cookie_internal::find_delta_cookie_idx(jar, c.name[..]);
    if idx >= 0 && idx < jar.cookies.len && idx < jar.states.len {
        jar.cookies[idx] = c;
        if idx < jar.states.len { jar.states[idx] = state; }
        return true;
    }
    let saved_cookies = jar.cookies.len;
    let saved_states = jar.states.len;
    var committed = false;
    defer if !committed {
        jar.cookies.resize(saved_cookies);
        jar.states.resize(saved_states);
    };
    guard jar.cookies.try_push(c) && jar.states.try_push(state) else { return false; }
    committed = true;
    return true;
}

// Records a cookie parsed from an incoming HTTP `Cookie` request header without marking it as a response delta.
fn add_original(jar: ServerCookieDeltaJar&, c: CanonicalCookie) -> bool {
    return cookie_internal::set_delta_cookie(jar, c, cookie_internal::COOKIE_DELTA_ORIGINAL);
}

// Adds or updates a cookie in the server jar and marks it for emission in `Set-Cookie` response deltas.
fn add(jar: ServerCookieDeltaJar&, c: CanonicalCookie) -> bool {
    return cookie_internal::set_delta_cookie(jar, c, cookie_internal::COOKIE_DELTA_ADDED);
}

fn wing_cookie_internal::make_delta_removal_cookie(
    existing: const cookie::CanonicalCookie&,
    incoming: cookie::CanonicalCookie,
) -> cookie::CanonicalCookie {
    var rem = incoming;
    if !incoming.has_domain_attr && incoming.domain.len == 0 && existing.domain.len > 0 {
        let _ = rem.domain.try_set(existing.domain[..]);
        rem.host_only = existing.host_only;
        rem.has_domain_attr = existing.has_domain_attr;
    }
    if !incoming.has_path_attr && existing.path.len > 0 {
        let _ = rem.path.try_set(existing.path[..]);
        rem.has_path_attr = existing.has_path_attr;
    }
    rem.secure = existing.secure || incoming.secure;
    rem.partitioned = existing.partitioned || incoming.partitioned;
    if rem.partitioned && rem.partition_key.len == 0 && existing.partition_key.len > 0 {
        let _ = rem.partition_key.try_set(existing.partition_key[..]);
    }
    cookie_internal::make_removal(rem);
    return rem;
}

// Removes a cookie from the server jar. If the cookie was present in `original` cookies, converts it into
// a removal cookie (`Max-Age=0`) in the response delta; otherwise deletes it from the jar.
fn remove(jar: ServerCookieDeltaJar&, c: CanonicalCookie) -> bool {
    let idx = cookie_internal::find_delta_cookie_idx(jar, c.name[..]);
    guard idx >= 0 && idx < jar.cookies.len && idx < jar.states.len else { return false; }
    let cur_state = jar.states[idx];
    if cur_state == cookie_internal::COOKIE_DELTA_ORIGINAL
        || cur_state == cookie_internal::COOKIE_DELTA_REMOVED {
        jar.cookies[idx] = cookie_internal::make_delta_removal_cookie(jar.cookies[idx], c);
        if idx < jar.states.len { jar.states[idx] = cookie_internal::COOKIE_DELTA_REMOVED; }
        return true;
    }
    let last_idx = goose_core::sub_sat_i64(jar.cookies.len, 1);
    if idx < last_idx && last_idx < jar.cookies.len && last_idx < jar.states.len {
        jar.cookies[idx] = jar.cookies[last_idx];
        if idx < jar.states.len && last_idx < jar.states.len {
            jar.states[idx] = jar.states[last_idx];
        }
    }
    let _ = jar.cookies.pop();
    let _ = jar.states.pop();
    return true;
}

fn wing_cookie_internal::try_flush_delta_cookie(
    c:           const cookie::CanonicalCookie&,
    state:       u8,
    cookie_line: u8[..5120]&,
    headers:     http::HeaderMap&,
) -> bool {
    guard state == cookie_internal::COOKIE_DELTA_ADDED
        || state == cookie_internal::COOKIE_DELTA_REMOVED else {
        return true;
    }
    cookie_line.clear();
    return cookie_internal::try_format_cookie(c, cookie_line)
        && headers.append_header("Set-Cookie", cookie_line[..]);
}

// Emits `Set-Cookie` headers into `headers` exclusively for `COOKIE_DELTA_ADDED`
// and `COOKIE_DELTA_REMOVED` entries in `jar`.
fn flush_deltas(jar: const ServerCookieDeltaJar&, headers: http::HeaderMap&) -> bool {
    let saved_headers = headers;
    var committed = false;
    defer if !committed {
        headers = saved_headers;
    };
    var cookie_line: u8[..5120] = [];
    for &c, idx in jar.cookies {
        guard idx < jar.states.len else { break; }
        guard cookie_internal::try_flush_delta_cookie(
            c, jar.states[idx], cookie_line, headers,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}
