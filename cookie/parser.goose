// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Set-Cookie header parsing, date tokenization, and cookie URL models (RFC 6265bis).
// ============================================================================
// Set-Cookie & Cookie Header Parser (cookie/parser.goose, RFC 6265bis §5.5)
// ----------------------------------------------------------------------------
//   Set-Cookie header -> parse_canonical_set_cookie -> (CanonicalCookie, DeleteCause, ok)
//   Cookie header     -> next_span -> zero-copy (span_name, span_value)
//   Date / URL / %xx  -> parse_date_us / parse_canonical_cookie_url / {de,en}code_percent
//
// Usage:
//   let c, cause, ok = cookie::parse_canonical_set_cookie(hdr, "example.com", "/", now_us);
// ============================================================================
namespace wing_cookie;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .limits;
import .constants;
import .canonical;
import .psl;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;

// ---- ingestion pipeline & set-cookie parser --------------------------------

inline fn wing_cookie_internal::reset_canonical_cookie(c: cookie::CanonicalCookie&) {
    c.name.clear();
    c.value.clear();
    if c.encrypted_value.len > 0 { c.encrypted_value.clear(); }
    c.domain.clear();
    let _ = c.path.try_set("/");
    c.creation_utc = 0;
    c.last_access_utc = 0;
    c.last_update_utc = 0;
    c.expires_utc = 0;
    if c.partition_key.len > 0 { c.partition_key.clear(); }
    c.source_port = -1;
    c.host_only = true;
    c.has_domain_attr = false;
    c.has_path_attr = false;
    c.persistent = false;
    c.secure = false;
    c.httponly = false;
    c.partitioned = false;
    c.same_site = cookie::SameSite.Default;
    c.priority = cookie::Priority.Medium;
    c.source_scheme = cookie::SourceScheme.Unset;
    c.creation_seq = 0;
    c.domain_hash = 0;
    c.next_bucket = -1;
}

fn wing_cookie_internal::normalize_default_domain_into(default_domain: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    let raw = default_domain.trim_byte('[').trim_byte(']');
    guard raw.len > 0 else { return true; }
    if !goose_core::is_pure_ascii(raw) {
        return url::punycode_encode_domain(raw, out);
    }
    guard out.try_set(raw) else { return false; }
    to_lower(out[..]);
    return true;
}

fn wing_cookie_internal::parse_set_cookie_with_clean_default_into(
    unparsed_attrs:   const u8[:],
    clean_def_domain: const u8[:],
    def_is_simple:    bool,
    default_path:     const u8[:],
    now_us:           i64,
    out:              cookie::CanonicalCookie&,
) -> cookie::DeleteCause, bool {
    guard out.domain.try_set(clean_def_domain) else { return cookie::DeleteCause.UNKNOWN, false; }
    let eff_default_path = if default_path.len > 0 && default_path[0] == '/' { default_path } else { "/" };
    guard out.path.try_set(eff_default_path) else { return cookie::DeleteCause.UNKNOWN, false; }
    out.host_only = true;
    out.creation_utc = now_us;
    out.last_access_utc = now_us;
    out.last_update_utc = now_us;

    var has_max_age = false;
    if unparsed_attrs.len > 0 {
        var tok = goose_core::make_byte_tokenizer(unparsed_attrs, ';');
        loop {
            let raw_attr, has_attr = goose_core::token_next(tok);
            guard has_attr else { break; }
            cookie_internal::apply_parsed_attribute(
                out, raw_attr, has_max_age, clean_def_domain, eff_default_path, now_us,
            );
        }
    }

    guard cookie_internal::validate_parsed_domain(out, clean_def_domain, def_is_simple)
        && cookie_internal::has_valid_prefix_attributes(out, out.name[..]) else {
        return cookie::DeleteCause.UNKNOWN, false;
    }

    // RFC 6265bis Section 5.5.7 & CHIPS: SameSite=None and Partitioned require Secure
    if (out.same_site == cookie::SameSite.None || out.partitioned) && !out.secure {
        return cookie::DeleteCause.UNKNOWN, false;
    }

    return cookie::DeleteCause.UNKNOWN, true;
}

fn wing_cookie_internal::parse_set_cookie_slow_default_into(
    unparsed_attrs: const u8[:],
    default_domain: const u8[:],
    default_path:   const u8[:],
    now_us:         i64,
    out:            cookie::CanonicalCookie&,
) -> cookie::DeleteCause, bool {
    var def_dom_buf: u8[..256] = [];
    guard cookie_internal::normalize_default_domain_into(default_domain, def_dom_buf) else {
        return cookie::DeleteCause.UNKNOWN, false;
    }
    return cookie_internal::parse_set_cookie_with_clean_default_into(
        unparsed_attrs, def_dom_buf[..], false, default_path, now_us, out,
    );
}

// Parses a Set-Cookie response header in place into out (RFC 6265bis Section 5.5), avoiding
// zeroing a fresh ~6 KiB CanonicalCookie when reusing a struct in a loop.
// Note: returns DeleteCause.CONTROL_CHAR on prohibited CTL bytes and DeleteCause.UNKNOWN on all
// other outcomes (including ok = true); check the bool return value for parse success.
// For server-side Cookie request headers ("a=1; b=2"), use parse_server_cookie_header (store.goose)
// or next_span / find_cookie_value below.
//
// Example:
//   header_val = "id=123; Secure; SameSite=Strict", out = CanonicalCookie { .. }
//   populates out, returns: cause = UNKNOWN, ok = true
fn parse_canonical_set_cookie_into(
    header_val:     const u8[:],
    default_domain: const u8[:],
    default_path:   const u8[:],
    now_us:         i64,
    out:            CanonicalCookie&,
) -> DeleteCause, bool {
    cookie_internal::reset_canonical_cookie(out);

    guard header_val.len > 0 else { return DeleteCause.UNKNOWN, false; }
    if cookie_internal::has_prohibited_ctl(header_val) {
        return DeleteCause.CONTROL_CHAR, false;
    }

    let unparsed_attrs, payload_ok = cookie_internal::parse_payload_pair(header_val, out);
    guard payload_ok else { return DeleteCause.UNKNOWN, false; }

    if cookie_internal::is_simple_cookie_host(default_domain) {
        return cookie_internal::parse_set_cookie_with_clean_default_into(
            unparsed_attrs, default_domain, true, default_path, now_us, out,
        );
    }
    return cookie_internal::parse_set_cookie_slow_default_into(
        unparsed_attrs, default_domain, default_path, now_us, out,
    );
}

// Parses a Set-Cookie response header into a new CanonicalCookie (RFC 6265bis Section 5.5).
// Enforces payload length caps, rejects control characters, and applies TTL limits.
// Check the returned bool for success (cause is CONTROL_CHAR for CTL bytes and UNKNOWN otherwise).
// Use parse_canonical_set_cookie_into to reuse a struct across many headers.
//
// Example:
//   header_val = "id=123; Secure; SameSite=Strict"
//   returns: cookie, cause = UNKNOWN, ok = true
fn parse_canonical_set_cookie(
    header_val:     const u8[:],
    default_domain: const u8[:],
    default_path:   const u8[:],
    now_us:         i64,
) -> CanonicalCookie, DeleteCause, bool {
    var parsed_cookie = CanonicalCookie { .. };
    let cause, ok = parse_canonical_set_cookie_into(header_val, default_domain, default_path, now_us, parsed_cookie);
    return parsed_cookie, cause, ok;
}

// ---- date parser -----------------------------------------------------------

struct wing_cookie_internal::DateParts {
    hour:   i64 = 0,
    minute: i64 = 0,
    second: i64 = 0,
    day:    i64 = 0,
    month:  i64 = 0,
    year:   i64 = 0,
}

// Parses a cookie date string into a microsecond UTC timestamp (RFC 6265 Section 5.1.1).
//
// Example:
//   raw = "Wed, 09 Jun 2021 10:18:14 GMT"
//   returns: 1623233894000000, ok = true
fn parse_date_us(raw: const u8[:]) -> i64, bool {
    guard raw.len > 0 else { return 0, false; }

    var parts, scanned = cookie_internal::scan_date_tokens(raw);
    guard scanned else { return 0, false; }

    parts.year = cookie_internal::normalize_year(parts.year);
    guard cookie_internal::is_valid_calendar_date(parts) else { return 0, false; }

    let total_days = core::civil_to_days(parts.year, parts.month, parts.day);
    let days_sec = goose_core::mul_sat_i64(total_days, 86400);
    let min_sec = goose_core::add_sat_i64(goose_core::mul_sat_i64(parts.minute, 60), parts.second);
    let hms_sec = goose_core::add_sat_i64(goose_core::mul_sat_i64(parts.hour, 3600), min_sec);
    let total_sec = goose_core::add_sat_i64(days_sec, hms_sec);
    return goose_core::mul_sat_i64(total_sec, 1000000), true; // Microseconds UTC
}

// ---- url dissection & routing model --------------------------------------

// CanonicalCookieURL represents a dissected URL for cookie routing and origin binding.
struct CanonicalCookieURL {
    scheme:    u8[..16]   = [],
    host:      u8[..256]  = [],
    path:      u8[..2048] = "/",
    port:      i32        = 80,
    is_secure: bool       = false,
}

inline fn wing_cookie_internal::is_http_cookie_scheme(scheme: const u8[:]) -> bool {
    return scheme.eq_ascii_fold("http") || scheme.eq_ascii_fold("https");
}

// Validates a clean ASCII cookie URL path without dot-segments, backslashes, or percent-escapes.
checkfree fn wing_cookie_internal::is_simple_cookie_path(path: const u8[:]) -> bool {
    guard path.len > 0 && path.len <= 2048 && path[0] == '/' else { return false; }
    var prev: u8 = 0;
    for b in path {
        if b <= 0x20 || b >= 0x7F || b == '%' || b == '\\' || b == '"' ||
            b == '<' || b == '>' || b == '`' || b == '{' || b == '}' {
            return false;
        }
        if b == '.' && prev == '/' { return false; }
        prev = b;
    }
    return true;
}

// Zero-copy fast path slicing already-canonical lowercase http(s)://host[/path][?query][#frag]
// without allocating CanonicalCookieURL (2.3 KiB) or core::Url (2.5 KiB).
// Returns (scheme, host, path, port, is_secure, ok).
checkfree fn wing_cookie_internal::try_slice_simple_cookie_url(
    raw_url: const u8[:],
) -> const u8[:], const u8[:], const u8[:], i32, bool, bool {
    var scheme:     const u8[:] = "";
    var auth_start: i64         = 0;
    var port:       i32         = 80;
    var is_secure = false;
    if raw_url.starts_with("https://") {
        scheme = "https";
        auth_start = 8;
        port = 443;
        is_secure = true;
    } else if raw_url.starts_with("http://") {
        scheme = "http";
        auth_start = 7;
    } else {
        return "", "", "", 0, false, false;
    }
    guard auth_start > 0 && auth_start <= raw_url.len else { return "", "", "", 0, false, false; }
    let tail = raw_url[auth_start..];
    var host_end = tail.len;
    for i in tail.len {
        let b = tail[i];
        if b == '/' || b == '?' || b == '#' {
            host_end = i;
            break;
        }
    }
    guard host_end > 0 && host_end <= tail.len else { return "", "", "", 0, false, false; }
    let host = tail[..host_end];
    guard cookie_internal::is_simple_cookie_host(host) else { return "", "", "", 0, false, false; }
    if host_end == tail.len || tail[host_end] != '/' {
        return scheme, host, "/", port, is_secure, true;
    }
    let path_tail = tail[host_end..];
    var path_end = path_tail.len;
    for i in path_tail.len {
        let b = path_tail[i];
        if b == '?' || b == '#' {
            path_end = i;
            break;
        }
    }
    guard path_end > 0 && path_end <= path_tail.len else { return "", "", "", 0, false, false; }
    let path = path_tail[..path_end];
    guard cookie_internal::is_simple_cookie_path(path) else { return "", "", "", 0, false, false; }
    return scheme, host, path, port, is_secure, true;
}

// Parses an HTTP/HTTPS URL into CanonicalCookieURL components, normalizing IPv6 brackets
// and defaulting empty paths to '/' (RFC 6265bis).
// Rejects non-HTTP(S) schemes and schemeless/relative inputs.
//
// Example:
//   raw_url = "https://example.com/path"
//   returns: CanonicalCookieURL { scheme: "https", host: "example.com", path: "/path", .. }
// Defense(cookie-url-norm): Strips userinfo/fragment from cookie URLs, normalizes dot-segments,
// and orders query before fragment.
fn parse_canonical_cookie_url(raw_url: const u8[:]) -> CanonicalCookieURL {
    var parsed_url = CanonicalCookieURL { .. };
    let parsed, url_err = url::parse(raw_url);
    if parsed.valid {
        guard parsed.is_http_or_https() && parsed_url.scheme.try_set(parsed.scheme()) else {
            return CanonicalCookieURL { .. };
        }
        parsed_url.is_secure = parsed.is_secure_scheme();
        let h_str = parsed.hostname();
        let after_open, has_open = h_str.strip_prefix("[");
        let stripped_h, has_close = after_open.strip_suffix("]");
        let clean_h = if has_open && has_close { stripped_h } else { h_str };
        guard clean_h.len > 0 && parsed_url.host.try_set(clean_h) else {
            return CanonicalCookieURL { .. };
        }
        to_lower(parsed_url.host[..]);
        let p_str = parsed.pathname();
        let eff_p = if p_str.len > 0 { p_str } else { "/" };
        guard parsed_url.path.try_set(eff_p) else {
            return CanonicalCookieURL { .. };
        }
        parsed_url.port = parsed.effective_port();
        return parsed_url;
    }

    guard url_err == url::ParseError.InputTooLong else {
        return CanonicalCookieURL { .. };
    }

    var rest_url = raw_url;
    let after_https, is_https = raw_url.strip_prefix_fold("https://");
    if is_https {
        let _ = parsed_url.scheme.try_set("https");
        parsed_url.is_secure = true;
        parsed_url.port = 443;
        rest_url = after_https;
    } else {
        let after_http, is_http = raw_url.strip_prefix_fold("http://");
        guard is_http else { return CanonicalCookieURL { .. }; }
        let _ = parsed_url.scheme.try_set("http");
        parsed_url.is_secure = false;
        parsed_url.port = 80;
        rest_url = after_http;
    }

    let host_part, path_part = cookie_internal::split_url_host_and_path(rest_url);
    var port_val = parsed_url.port;
    let host_slice = cookie_internal::extract_url_host_and_port_slice(host_part, port_val);
    guard host_slice.len > 0 && parsed_url.host.try_set(host_slice) else {
        return CanonicalCookieURL { .. };
    }
    to_lower(parsed_url.host[..]);

    let eff_path = if path_part.len > 0 { path_part } else { "/" };
    parsed_url.path.clear();
    guard url::normalize_path(eff_path, parsed_url.path) else {
        return CanonicalCookieURL { .. };
    }
    parsed_url.port = port_val;
    return parsed_url;
}

fn wing_cookie_internal::split_url_host_and_path(rest_url: const u8[:]) -> const u8[:], const u8[:] {
    let slash_idx = goose_core::find_byteset(rest_url, "/\\?#");
    guard slash_idx >= 0 && slash_idx < rest_url.len else { return rest_url, "/"; }
    let host_part = rest_url[..slash_idx];
    let sep = rest_url[slash_idx];
    guard sep == '/' || sep == '\\' else { return host_part, "/"; }
    let tail = rest_url[slash_idx..];
    let rel_q = goose_core::find_byteset(tail, "?#");
    if rel_q >= 0 && rel_q <= tail.len {
        return host_part, tail[..rel_q];
    }
    return host_part, tail;
}

// Extracts host slice and port from host:port string.
//
// Example:
//   host_part = "localhost:8080", port_out = 80
//   returns: "localhost", port_out = 8080
fn wing_cookie_internal::extract_url_host_and_port_slice(host_part: const u8[:], port_out: i32&) -> const u8[:] {
    guard host_part.len > 0 else { return ""; }
    if host_part[0] == '[' {
        let ipv6_slice, after_bracket, has_close = host_part[1..].split_once_byte(']');
        guard has_close && ipv6_slice.len > 0 && url::is_ip_address_literal(ipv6_slice) else {
            return "";
        }
        if after_bracket.len == 0 {
            return ipv6_slice;
        }
        guard after_bracket[0] == ':' else { return ""; }
        let port_val, port_ok = after_bracket[1..].parse_i64_dec();
        guard port_ok && port_val > 0 && port_val <= 65535 else { return ""; }
        port_out = port_val as i32;
        return ipv6_slice;
    }
    if url::is_ip_address_literal(host_part) {
        return host_part;
    }
    let host_slice, port_slice, has_colon = host_part.split_once_byte(':');
    let candidate = if has_colon { host_slice } else { host_part };
    guard cookie_internal::is_valid_domain_attr(candidate) && !candidate.contains_byte('@') else {
        return "";
    }
    if has_colon {
        let port_val, port_ok = port_slice.parse_i64_dec();
        guard port_ok && port_val > 0 && port_val <= 65535 else { return ""; }
        port_out = port_val as i32;
    }
    return candidate;
}

// ---- internal implementation helpers ---------------------------------------

inline fn wing_cookie_internal::apply_date_token(
    token:      const u8[:],
    parts:      cookie_internal::DateParts&,
    found_mask: u8&,
) {
    if (found_mask & 1) == 0 && cookie_internal::try_parse_time(token, parts.hour, parts.minute, parts.second) {
        found_mask |= 1;
    } else if (found_mask & 2) == 0 && cookie_internal::try_parse_dom(token, parts.day) {
        found_mask |= 2;
    } else if (found_mask & 4) == 0 && cookie_internal::try_parse_month(token, parts.month) {
        found_mask |= 4;
    } else if (found_mask & 8) == 0 && cookie_internal::try_parse_year(token, parts.year) {
        found_mask |= 8;
    }
}

// Scans cookie date tokens into day, month, year, and time components.
//
// Example:
//   raw = "Wed, 09 Jun 2021 10:18:14 GMT"
//   returns: DateParts{hour=10, minute=18, second=14, day=9, month=6, year=2021}, true
fn wing_cookie_internal::scan_date_tokens(raw: const u8[:]) -> cookie_internal::DateParts, bool {
    var parts = cookie_internal::DateParts { .. };
    var found_mask: u8  = 0;
    var tok_start:  i64 = -1;
    for b, idx in raw {
        if cookie_internal::is_date_delimiter(b) {
            if tok_start >= 0 && tok_start < idx {
                cookie_internal::apply_date_token(raw[tok_start..idx], parts, found_mask);
            }
            tok_start = -1;
        } else if tok_start < 0 {
            tok_start = idx;
        }
    }
    if tok_start >= 0 && tok_start < raw.len {
        cookie_internal::apply_date_token(raw[tok_start..], parts, found_mask);
    }
    return parts, found_mask == 15;
}

fn wing_cookie_internal::is_valid_calendar_date(parts: const cookie_internal::DateParts&) -> bool {
    guard parts.month >= 1 && parts.month <= 12 else { return false; }
    guard parts.day >= 1 && parts.day <= core::days_in_month(parts.year, parts.month) else { return false; }
    guard parts.year >= 1601 && parts.year <= 9999 else { return false; }
    guard parts.hour >= 0 && parts.hour <= 23
        && parts.minute >= 0 && parts.minute <= 59
        && parts.second >= 0 && parts.second <= 59 else { return false; }
    return true;
}

fn wing_cookie_internal::is_date_delimiter(char_byte: u8) -> bool {
    return char_byte == 0x09 ||
           (char_byte >= 0x20 && char_byte <= 0x2F) ||
           (char_byte >= 0x3B && char_byte <= 0x40) ||
           (char_byte >= 0x5B && char_byte <= 0x60) ||
           (char_byte >= 0x7B && char_byte <= 0x7E);
}

// Parses 1 or 2 leading ASCII digits (rejecting 3+ digits per RFC 6265 Section 5.1.1).
//
// Example:
//   s = "09GMT" -> returns: 9, ok = true
fn wing_cookie_internal::parse_1_2_digits(s: const u8[:]) -> i64, bool {
    guard s.len >= 1 && goose_core::is_ascii_digit(s[0]) else { return 0, false; }
    if s.len >= 3 && goose_core::is_ascii_digit(s[2]) { return 0, false; }
    let digits = if s.len >= 2 && goose_core::is_ascii_digit(s[1]) { s[..2] } else { s[..1] };
    return digits.parse_i64_dec();
}

// Parses an RFC 6265 `time` token (`HH:MM:SS`) into hour, minute, and second.
//
// Example:
//   token = "08:49:37" -> returns: true, hour = 8, minute = 49, second = 37
fn wing_cookie_internal::try_parse_time(token: const u8[:], hour: i64&, minute: i64&, second: i64&) -> bool {
    let h_str, rest1, ok1 = token.split_once_byte(':');
    guard ok1 && h_str.len >= 1 && h_str.len <= 2 && goose_core::is_ascii_digit(h_str[0]) else {
        return false;
    }
    let m_str, sec_part, ok2 = rest1.split_once_byte(':');
    guard ok2 && m_str.len >= 1 && m_str.len <= 2 && goose_core::is_ascii_digit(m_str[0]) else {
        return false;
    }
    let hour_val, hour_ok = h_str.parse_i64_dec();
    let minute_val, minute_ok = m_str.parse_i64_dec();
    let second_val, second_ok = cookie_internal::parse_1_2_digits(sec_part);
    guard hour_ok && minute_ok && second_ok else { return false; }

    hour = hour_val;
    minute = minute_val;
    second = second_val;
    return true;
}

// Parses a 1-2 digit day-of-month prefix from `token`.
//
// Example:
//   token = "06" -> returns: true, day = 6
fn wing_cookie_internal::try_parse_dom(token: const u8[:], day: i64&) -> bool {
    let day_val, day_ok = cookie_internal::parse_1_2_digits(token);
    guard day_ok else { return false; }
    day = day_val;
    return true;
}

// Parses a 3-letter month prefix into `month` (1..12).
//
// Example:
//   token = "Nov" -> returns: true, month = 11
fn wing_cookie_internal::try_parse_month(token: const u8[:], month: i64&) -> bool {
    let month_val = cookie_internal::parse_month_name(token);
    guard month_val > 0 else { return false; }
    month = month_val;
    return true;
}

// Counts 2-4 leading ASCII digits in a year token; returns -1 if out of range.
//
// Example:
//   token = "2021GMT" -> returns: 4
fn wing_cookie_internal::scan_year_digit_len(token: const u8[:]) -> i64 {
    var digit_len: i64 = 0;
    for b in token {
        guard goose_core::is_ascii_digit(b) else { break; }
        digit_len += 1;
        guard digit_len <= 4 else { return -1; }
    }
    return if digit_len >= 2 { digit_len } else { -1 };
}

// Parses a 2-4 digit year token and normalizes 2-digit years per RFC 6265 Section 5.1.1.
//
// Example:
//   token = "94" -> returns: true, year = 1994
fn wing_cookie_internal::try_parse_year(token: const u8[:], year: i64&) -> bool {
    let digit_len = cookie_internal::scan_year_digit_len(token);
    guard digit_len >= 2 && digit_len <= token.len else { return false; }
    let year_val, year_ok = token[..digit_len].parse_i64_dec();
    guard year_ok else { return false; }
    let norm_yr = cookie_internal::normalize_year(year_val);
    guard norm_yr >= 1601 else { return false; }
    year = norm_yr;
    return true;
}

fn wing_cookie_internal::normalize_year(year: i64) -> i64 {
    if year >= 70 && year <= 99 { return goose_core::add_sat_i64(year, 1900); }
    if year >= 0 && year <= 69 { return goose_core::add_sat_i64(year, 2000); }
    return year;
}

// Parses a three-letter, abbreviated, or full month name to 1-based month index (RFC 6265 Section 5.1.1).
//
// Example:
//   token = "Sept"
//   returns: 9
fn wing_cookie_internal::parse_month_name(token: const u8[:]) -> i64 {
    guard token.len >= 3 else { return 0; }

    if token.eq_ascii_fold("jan") || token.eq_ascii_fold("january") { return 1; }
    if token.eq_ascii_fold("feb") || token.eq_ascii_fold("february") { return 2; }
    if token.eq_ascii_fold("mar") || token.eq_ascii_fold("march") { return 3; }
    if token.eq_ascii_fold("apr") || token.eq_ascii_fold("april") { return 4; }
    if token.eq_ascii_fold("may") { return 5; }
    if token.eq_ascii_fold("jun") || token.eq_ascii_fold("june") { return 6; }
    if token.eq_ascii_fold("jul") || token.eq_ascii_fold("july") { return 7; }
    if token.eq_ascii_fold("aug") || token.eq_ascii_fold("august") { return 8; }
    if token.eq_ascii_fold("sep") || token.eq_ascii_fold("sept") || token.eq_ascii_fold("september") { return 9; }
    if token.eq_ascii_fold("oct") || token.eq_ascii_fold("october") { return 10; }
    if token.eq_ascii_fold("nov") || token.eq_ascii_fold("november") { return 11; }
    if token.eq_ascii_fold("dec") || token.eq_ascii_fold("december") { return 12; }

    return 0;
}

// Validates RFC 6265bis Section 5.6 cookie prefix attributes on `cookie_val`.
fn wing_cookie_internal::has_valid_prefix_attributes(
    cookie_val:  const cookie::CanonicalCookie&,
    cookie_name: const u8[:],
) -> bool {
    if cookie_name.len == 0 {
        let cookie_value = cookie_val.value[..];
        guard cookie_value.len >= 7 && cookie_value[0] == '_' && cookie_value[1] == '_' else {
            return true;
        }
        if cookie_value.starts_with_fold("__host-http-") ||
           cookie_value.starts_with_fold("__host-") ||
           cookie_value.starts_with_fold("__http-") ||
           cookie_value.starts_with_fold("__secure-") {
            return false;
        }
        return true;
    }

    guard cookie_name.len >= 7 && cookie_name[0] == '_' && cookie_name[1] == '_' else {
        return true;
    }
    if cookie_name.starts_with_fold("__host-http-") {
        return cookie_val.secure && cookie_val.httponly && !cookie_val.has_domain_attr
            && cookie_val.host_only && cookie_val.has_path_attr && cookie_val.path[..] == "/";
    }
    if cookie_name.starts_with_fold("__host-") {
        return cookie_val.secure && !cookie_val.has_domain_attr
            && cookie_val.host_only && cookie_val.has_path_attr && cookie_val.path[..] == "/";
    }
    if cookie_name.starts_with_fold("__http-") {
        return cookie_val.secure && cookie_val.httponly;
    }
    if cookie_name.starts_with_fold("__secure-") {
        return cookie_val.secure;
    }
    return true;
}

// Parses the initial name=value pair of a Set-Cookie header (RFC 6265 Section 5.2).
//
// Example:
//   header_val = "session=xyz; Secure"
//   returns: " Secure", ok = true
fn wing_cookie_internal::parse_payload_pair(
    header_val: const u8[:],
    cookie_ref: cookie::CanonicalCookie&,
) -> const u8[:], bool {
    let name_val_part, unparsed_attrs, _ = header_val.split_once_byte(';');
    let lhs, rhs, has_eq = name_val_part.split_once_byte('=');
    let raw_name = if has_eq { lhs.trim_lws() } else { "" };
    let raw_val = if has_eq { rhs.trim_lws() } else { name_val_part.trim_lws() };

    guard raw_name.len > 0 || raw_val.len > 0 else { return "", false; }
    guard cookie_internal::is_valid_cookie_pair(raw_name, raw_val) else { return "", false; }

    var committed = false;
    defer if !committed {
        cookie_ref.name.clear();
        cookie_ref.value.clear();
    };
    guard cookie_ref.name.try_set(raw_name) && cookie_ref.value.try_set(raw_val) else {
        return "", false;
    }
    committed = true;
    return unparsed_attrs, true;
}

fn wing_cookie_internal::apply_parsed_attribute(
    cookie_ref:     cookie::CanonicalCookie&,
    raw_attr:       const u8[:],
    has_max_age:    bool&,
    default_domain: const u8[:],
    default_path:   const u8[:],
    now_us:         i64,
) {
    let clean_attr = raw_attr.trim_lws();
    guard clean_attr.len > 0 else { return; }

    let lhs, rhs, has_eq = clean_attr.split_once_byte('=');
    let attr_name = if has_eq { lhs.trim_lws() } else { clean_attr };
    guard attr_name.len > 0 else { return; }
    let attr_val = if has_eq { rhs.trim_lws() } else { "" };
    let first = attr_name[0] | 32;

    if first == 'd' {
        guard attr_name.eq_ascii_fold("domain") else { return; }
        cookie_ref.has_domain_attr = true;
        if attr_val.len > cookie_internal::K_MAX_COOKIE_ATTR_VAL_LEN {
            cookie_ref.domain.clear();
            cookie_ref.host_only = false;
            return;
        }
        cookie_internal::apply_parsed_domain_attribute(cookie_ref, attr_val, default_domain);
        return;
    }

    guard attr_val.len <= cookie_internal::K_MAX_COOKIE_ATTR_VAL_LEN else { return; }

    if first == 'h' {
        if attr_name.eq_ascii_fold("httponly") { cookie_ref.httponly = true; }
    } else if first == 's' {
        if attr_name.eq_ascii_fold("secure") {
            cookie_ref.secure = true;
        } else if attr_name.eq_ascii_fold("samesite") {
            let parsed_ss = cookie::parse_same_site(attr_val);
            if parsed_ss != cookie::SameSite.Unknown { cookie_ref.same_site = parsed_ss; }
        }
    } else if first == 'p' {
        if attr_name.eq_ascii_fold("path") {
            cookie_ref.apply_parsed_path_attribute(attr_val, default_path);
        } else if attr_name.eq_ascii_fold("partitioned") {
            cookie_ref.partitioned = true;
        } else if attr_name.eq_ascii_fold("priority") {
            let parsed_prio = cookie::parse_priority(attr_val);
            if parsed_prio != cookie::Priority.Unknown { cookie_ref.priority = parsed_prio; }
        }
    } else if first == 'm' {
        if attr_name.eq_ascii_fold("max-age") {
            cookie_internal::apply_parsed_max_age_attribute(cookie_ref, attr_val, has_max_age, now_us);
        }
    } else if first == 'e' {
        if attr_name.eq_ascii_fold("expires") {
            cookie_internal::apply_parsed_expires_attribute(cookie_ref, attr_val, has_max_age, now_us);
        }
    }
}

fn wing_cookie_internal::apply_parsed_domain_attribute(
    cookie_ref:     cookie::CanonicalCookie&,
    attr_val:       const u8[:],
    default_domain: const u8[:],
) {
    if attr_val.len == 0 {
        cookie_ref.host_only = true;
        let _ = cookie_ref.domain.try_set(default_domain);
        to_lower(cookie_ref.domain[..]);
        return;
    }
    let clean_domain = if attr_val[0] == '.' { attr_val[1..] } else { attr_val };
    // RFC 6265 Section 5.2.3: If domain still begins with '.', ignore the domain attribute
    guard clean_domain.len > 0 && clean_domain[0] != '.' else { return; }
    cookie_ref.host_only = false;
    var set_ok = false;
    if goose_core::is_pure_ascii(clean_domain) {
        set_ok = cookie_ref.domain.try_set(clean_domain);
    } else {
        var ace_buf: u8[..256] = [];
        set_ok = url::punycode_encode_domain(clean_domain, ace_buf) && cookie_ref.domain.try_set(ace_buf[..]);
    }
    guard set_ok else {
        cookie_ref.domain.clear();
        return;
    }
    to_lower(cookie_ref.domain[..]);
}

fn apply_parsed_path_attribute(cookie_ref: CanonicalCookie&, attr_val: const u8[:], default_path: const u8[:] = "") {
    let is_abs = attr_val.len > 0 && attr_val[0] == '/';
    cookie_ref.has_path_attr = is_abs;
    let chosen = if is_abs { attr_val } else { default_path };
    guard chosen.len > 0 else { return; }
    if !cookie_ref.path.try_set(chosen) {
        cookie_ref.has_path_attr = false;
        let _ = cookie_ref.path.try_set("/");
    }
}

fn wing_cookie_internal::apply_parsed_max_age_attribute(
    cookie_ref:  cookie::CanonicalCookie&,
    attr_val:    const u8[:],
    has_max_age: bool&,
    now_us:      i64,
) {
    // RFC 6265 Section 5.2.2: The Max-Age Attribute - ignore if first char is not DIGIT or '-'
    guard attr_val.len > 0 && attr_val[0] != '+' else { return; }
    let is_neg = attr_val[0] == '-';
    let digits = if is_neg { attr_val[1..] } else { attr_val };
    guard digits.len > 0 else { return; }
    for b in digits {
        guard goose_core::is_ascii_digit(b) else { return; }
    }
    let parsed_val, max_age_ok = attr_val.parse_i64_dec();
    let max_age_val = if max_age_ok {
        parsed_val
    } else if is_neg {
        -1
    } else {
        cookie_internal::K_MAX_COOKIE_AGE_SEC
    };

    has_max_age = true;
    cookie_ref.persistent = true;
    if max_age_val <= 0 {
        cookie_ref.expires_utc = goose_core::sub_sat_i64(now_us, 1000000);
        return;
    }

    let capped_sec = min(max_age_val, cookie_internal::K_MAX_COOKIE_AGE_SEC);
    cookie_ref.expires_utc = goose_core::add_sat_i64(now_us, goose_core::mul_sat_i64(capped_sec, 1000000));
}

fn wing_cookie_internal::apply_parsed_expires_attribute(
    cookie_ref:  cookie::CanonicalCookie&,
    attr_val:    const u8[:],
    has_max_age: bool,
    now_us:      i64,
) {
    guard !has_max_age else { return; }

    let expires_us, expires_ok = cookie::parse_date_us(attr_val);
    guard expires_ok else { return; }

    cookie_ref.persistent = true;
    cookie_ref.expires_utc = min(expires_us, goose_core::add_sat_i64(now_us, cookie_internal::K_MAX_COOKIE_AGE_US));
}

inline fn wing_cookie_internal::try_fallback_exact_host_only(
    cookie_ref:     cookie::CanonicalCookie&,
    default_domain: const u8[:],
) -> bool {
    if default_domain.len > 0 && cookie_ref.domain[..].eq_ascii_fold(default_domain) {
        cookie_ref.host_only = true;
        return true;
    }
    return false;
}

fn wing_cookie_internal::validate_parsed_domain(
    cookie_ref:     cookie::CanonicalCookie&,
    default_domain: const u8[:],
    def_is_simple:  bool = false,
) -> bool {
    guard !cookie_ref.host_only else { return true; }

    let dom = cookie_ref.domain[..];
    if cookie_internal::is_simple_cookie_host(dom) {
        if !def_is_simple && default_domain.len > 0 && url::is_ip_address_literal(default_domain) {
            return cookie_internal::try_fallback_exact_host_only(cookie_ref, default_domain);
        }
        if cookie_internal::is_simple_public_suffix(dom) || !dom.contains_byte('.') {
            return cookie_internal::try_fallback_exact_host_only(cookie_ref, default_domain);
        }
        if default_domain.len > 0 {
            if def_is_simple {
                return default_domain == dom || cookie_internal::ends_with_dot_suffix(default_domain, dom);
            }
            return cookie::domain_match(default_domain, dom);
        }
        return true;
    }

    if !cookie_internal::is_valid_domain_attr(dom) {
        return false;
    }

    if url::is_ip_address_literal(dom)
        || (default_domain.len > 0 && url::is_ip_address_literal(default_domain)) {
        return cookie_internal::try_fallback_exact_host_only(cookie_ref, default_domain);
    }

    if cookie::is_public_suffix_domain(dom) {
        return cookie_internal::try_fallback_exact_host_only(cookie_ref, default_domain);
    }

    // Single-label hosts without dots cannot set domain cookies
    if !dom.contains_byte('.') {
        return cookie_internal::try_fallback_exact_host_only(cookie_ref, default_domain);
    }

    if default_domain.len > 0 && !cookie::domain_match(default_domain, dom) {
        return false;
    }

    return true;
}

// Zero-allocation 8-byte span descriptor for a cookie name-value pair in a raw Cookie: header.
struct Span {
    name_pos: u16 = 0,
    name_len: u16 = 0,
    val_pos:  u16 = 0,
    val_len:  u16 = 0,
}

fn wing_cookie_internal::parse_kv_span_checked(
    raw:        const u8[:],
    pair_start: i64,
    pair_end:   i64,
) -> cookie::Span, bool {
    var empty_span = cookie::Span { .. };
    guard raw.len <= 65535 && pair_end <= 65535 && pair_start >= 0 && pair_start <= pair_end
        && pair_end <= raw.len else {
        return empty_span, false;
    }

    let raw_pair = raw[pair_start..pair_end];
    guard !cookie_internal::has_prohibited_ctl(raw_pair) else {
        return empty_span, false;
    }

    let no_lead = raw_pair.trim_lws_start();
    let start = goose_core::sub_sat_i64(pair_end, no_lead.len);
    let pair_slice = no_lead.trim_lws_end();
    let end = goose_core::add_sat_i64(start, pair_slice.len);

    let name_raw, val_raw, has_eq = pair_slice.split_once_byte('=');
    if has_eq {
        let name_clean = name_raw.trim_lws_end();
        let val_clean = val_raw.trim_lws_start();
        guard (name_clean.len > 0 || val_clean.len > 0)
            && cookie_internal::is_valid_cookie_name(name_clean)
            && cookie_internal::is_valid_cookie_val(val_clean) else {
            return empty_span, false;
        }
        let val_start = goose_core::sub_sat_i64(end, val_clean.len);
        return cookie::Span {
            name_pos: start as u16,
            name_len: name_clean.len as u16,
            val_pos:  val_start as u16,
            val_len:  val_clean.len as u16,
        }, true;
    }

    guard pair_slice.len > 0 && cookie_internal::is_valid_cookie_name(pair_slice) else {
        return empty_span, false;
    }
    return cookie::Span {
        name_pos: start as u16,
        name_len: pair_slice.len as u16,
        val_pos:  end as u16,
        val_len:  0,
    }, true;
}

// Builds a Span from trimmed pair slice bounds.
//
// Example:
//   raw = "sid=xyz", pair_start = 0, pair_end = 7
//   returns: Span { name_pos: 0, name_len: 3, val_pos: 4, val_len: 3 }
fn parse_kv_span(raw: const u8[:], pair_start: i64, pair_end: i64) -> Span {
    let span, ok = cookie_internal::parse_kv_span_checked(raw, pair_start, pair_end);
    return if ok { span } else { Span { .. } };
}

// Iterates over `;`-separated pairs in a raw Cookie request header without allocating.
// Use this when scanning all cookies on the server; use find_cookie_value when you only need one
// name, or parse_server_cookie_header (store.goose) when you want CanonicalCookie structs.
// Trims leading/trailing OWS and advances cursor past the delimiter on success.
// On failure (`ok = false`), `cursor` remains unchanged.
//
// Example:
//   raw_header = "sid=xyz; theme=dark", cursor = 0
//   returns: span{0, 3, 4, 3}, ok = true, cursor = 9 (points after ';')
fn next_span(raw_header: const u8[:], cursor: i64&) -> Span, bool {
    var empty_span = Span { .. };
    let cur = cursor;
    guard cur >= 0 && cur < raw_header.len && raw_header.len <= 65535 else {
        return empty_span, false;
    }

    let rem = raw_header[cur..].trim_start_bytes(" \t;");
    guard rem.len > 0 else { return empty_span, false; }

    let pair_start = goose_core::sub_sat_i64(raw_header.len, rem.len);
    let pair_raw, rest, has_semi = rem.split_once_byte(';');
    let next_cur = if has_semi { goose_core::sub_sat_i64(raw_header.len, rest.len) } else { raw_header.len };

    let pair_trimmed = pair_raw.trim_lws_end();
    guard pair_trimmed.len > 0 else { return empty_span, false; }

    let span, ok = cookie_internal::parse_kv_span_checked(
        raw_header, pair_start, goose_core::add_sat_i64(pair_start, pair_trimmed.len),
    );
    guard ok else { return empty_span, false; }
    cursor = next_cur;
    return span, true;
}

// Extracts cookie value slice from raw wire header using span coordinates.
inline fn span_value(raw: const u8[:], span: Span) -> const u8[:] {
    let start: i64 = span.val_pos;
    let end = goose_core::add_sat_i64(start, span.val_len);
    guard start >= 0 && start <= end && end <= raw.len else { return ""; }
    return raw[start..end];
}

// Extracts cookie name slice from raw wire header using span coordinates.
inline fn span_name(raw: const u8[:], span: Span) -> const u8[:] {
    let start: i64 = span.name_pos;
    let end = goose_core::add_sat_i64(start, span.name_len);
    guard start >= 0 && start <= end && end <= raw.len else { return ""; }
    return raw[start..end];
}

// Looks up a single cookie value by name directly in a raw Cookie request header without
// allocating or building CanonicalCookie structs. Returns the first matching value and true.
//
// Example:
//   raw_header = "theme=dark; sid=abc123", name = "sid"
//   returns: "abc123", true
fn find_cookie_value(raw_header: const u8[:], name: const u8[:]) -> const u8[:], bool {
    guard raw_header.len <= 65535 && !cookie_internal::has_prohibited_ctl(raw_header)
        && name.len > 0 && cookie_internal::is_valid_cookie_name(name) else {
        return "", false;
    }
    var tok = goose_core::make_byte_tokenizer(raw_header, ';');
    loop {
        let pair, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let clean = pair.trim_lws();
        if clean.len == 0 { continue; }
        let span, valid = cookie_internal::parse_kv_span_checked(clean, 0, clean.len);
        if valid && span_name(clean, span) == name {
            return span_value(clean, span), true;
        }
    }
    return "", false;
}

// Percent-decodes a cookie name or value into `out` and validates that the decoded
// bytes form valid UTF-8 (cookie-rs `parse_encoded` compatibility).
//
// Example:
//   src = "hello%20world%21", out = []
//   returns: true, out = "hello world!"
fn decode_percent<B>(src: const u8[:], out: B&) -> bool {
    var tmp: u8[..4096] = [];
    guard url::percent_decode(src, tmp) && tmp[..].validate_utf8() else {
        return false;
    }
    return out.try_set(tmp[..]);
}

const wing_cookie_internal::UPPER_HEX: u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
];

// Percent-encodes bytes outside RFC 6265 `cookie-octet` (or '%') into `%XX` uppercase hex.
//
// Example:
//   src = "a b;c", out = []
//   returns: true, out = "a%20b%3Bc"
fn encode_percent<B>(src: const u8[:], out: B&) -> bool {
    var tmp: u8[..12288] = [];
    for b in src {
        if cookie_internal::is_cookie_octet(b) && b != '%' {
            guard tmp.try_push(b) else { return false; }
        } else {
            let hi = ((b >> 4) & 0x0F) as i64;
            let lo = (b & 0x0F) as i64;
            guard tmp.try_push('%')
                && tmp.try_push(cookie_internal::UPPER_HEX[hi])
                && tmp.try_push(cookie_internal::UPPER_HEX[lo]) else {
                return false;
            }
        }
    }
    return out.try_set(tmp[..]);
}
