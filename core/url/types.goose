// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// URL types, accessors, error codes and public factory functions.
namespace wing_core;

import std;

// ---- url parse errors and enumerations --------------------------------------

enum UrlParseError {
    None,
    EmptyInput,
    InputTooLong,
    PathTooDeep,
    InvalidScheme,
    MissingHost,
    InvalidHost,
    InvalidIpv6,
    InvalidPort,
    ForbiddenHostCodePoint,
    RelativeWithoutBase,
    OpaqueBaseCannotResolveRelative,
}

fn is_ok(err: UrlParseError) -> bool {
    return err == UrlParseError.None;
}

let URL_SCHEME_DELIM_SET = byte_set(":/\\?#");
let URL_AUTH_SPECIAL_DELIM_SET = byte_set("/\\?#");
let URL_AUTH_GENERIC_DELIM_SET = byte_set("/?#");
let URL_QUERY_HASH_SET = byte_set("?#");
let URL_HASH_SET = byte_set("#");
let URL_COLON_SET = byte_set(":");
let URL_AT_SET = byte_set("@");
let URL_TAB_CRLF_SET = byte_set("\t\r\n");

fn make_forbidden_host_set() -> ByteSet {
    var members: bool[256] = [false; 256];
    for b in 33 { members[b] = true; }
    members[0x7F] = true;
    let forbidden_chars: const u8[:] = "#%/:<>?@[\\]^|";
    for c in forbidden_chars {
        members[c as i64] = true;
    }
    return byte_set(members);
}
let URL_FORBIDDEN_HOST_SET = make_forbidden_host_set();

// ---- canonical url model with single buffer & index offsets ----------------

// Url represents a canonical WHATWG URL with a single normalized contiguous buffer
// (href) and compact index offsets, eliminating substring heap allocations.
struct Url {
    href:            u8[..2048] = [],
    scheme_end:      i32        = -1, // Index of ':' separating scheme
    username_start:  i32        = -1,
    username_end:    i32        = -1,
    password_start:  i32        = -1,
    password_end:    i32        = -1,
    host_start:      i32        = -1,
    host_end:        i32        = -1,
    port_start:      i32        = -1,
    port_end:        i32        = -1,
    pathname_start:  i32        = -1,
    pathname_end:    i32        = -1,
    search_start:    i32        = -1,
    search_end:      i32        = -1,
    hash_start:      i32        = -1,
    hash_end:        i32        = -1,
    port:            i32        = -1, // -1 if omitted or default
    is_special:      bool       = false,
    has_opaque_path: bool       = false,
    valid:           bool       = false,
}

// UrlView represents a zero-copy, non-owning view of a URL of arbitrary length.
// It holds slices directly pointing into the original input without buffer capacity limits,
// making it suitable for streaming inspection and arbitrarily long URLs (e.g. data URIs or huge tokens).
struct UrlView {
    raw:        const u8[:] = "",
    scheme:     const u8[:] = "",
    username:   const u8[:] = "",
    password:   const u8[:] = "",
    host:       const u8[:] = "",
    port:       i32         = -1,
    pathname:   const u8[:] = "",
    search:     const u8[:] = "",
    hash:       const u8[:] = "",
    is_special: bool        = false,
    valid:      bool        = false,
}

fn href(view: const UrlView&) -> const u8[:] { return view.raw; }
fn scheme(view: const UrlView&) -> const u8[:] { return view.scheme; }
fn host(view: const UrlView&) -> const u8[:] { return view.host; }
fn hostname(view: const UrlView&) -> const u8[:] { return view.host; }
fn pathname(view: const UrlView&) -> const u8[:] { return view.pathname; }
fn search(view: const UrlView&) -> const u8[:] { return view.search; }
fn hash(view: const UrlView&) -> const u8[:] { return view.hash; }
fn port(view: const UrlView&) -> i32 { return view.port; }
fn is_valid(view: const UrlView&) -> bool { return view.valid; }

// ---- origin and registrable site models ------------------------------------

enum OriginKind {
    Tuple,
    Opaque,
}

struct Origin {
    kind:   OriginKind = OriginKind.Tuple,
    scheme: u8[..64]   = [],
    host:   u8[..256]  = [],
    port:   i32        = -1,
    nonce:  u64        = 0,
}

struct RegistrableSite {
    scheme:             u8[..64]  = [],
    registrable_domain: u8[..256] = [],
}

// Global monotonic nonce generator for opaque origins
var g_opaque_nonce_counter = 1 as u64;

fn new_opaque_origin() -> Origin {
    var orig = Origin { kind: OriginKind.Opaque, nonce: g_opaque_nonce_counter, .. };
    g_opaque_nonce_counter += 1;
    if g_opaque_nonce_counter == 0 { g_opaque_nonce_counter = 1; }
    return orig;
}

fn default_port_for_scheme(scheme_str: const u8[:]) -> i32 {
    if eq_ascii_fold(scheme_str, "http") || eq_ascii_fold(scheme_str, "ws") { return 80; }
    if eq_ascii_fold(scheme_str, "https") || eq_ascii_fold(scheme_str, "wss") { return 443; }
    if eq_ascii_fold(scheme_str, "ftp") { return 21; }
    return -1;
}

inline fn format_bracketed_ipv6_no_zone<B>(host: const u8[:], out: B&) -> bool {
    let inner = strip_ipv6_brackets(host);
    let addr_part, _, _ = split_once_byte(inner, '%');
    var comp_ipv6: u8[..64] = [];
    guard parse_and_compress_ipv6(addr_part, comp_ipv6) &&
          out.try_push('[') &&
          out.try_append(comp_ipv6[..]) &&
          out.try_push(']') else {
        out.clear();
        return false;
    }
    return true;
}

fn new_origin_tuple(scheme: const u8[:], host: const u8[:], port: i32) -> Origin {
    guard scheme.len > 0 && scheme.len <= 64 else { return new_opaque_origin(); }
    var eff_port = port;
    if eff_port < 0 {
        eff_port = default_port_for_scheme(scheme);
    }
    var orig = Origin { kind: OriginKind.Tuple, port: eff_port, .. };
    guard orig.scheme.try_append(scheme) else { return new_opaque_origin(); }
    to_lower(orig.scheme[..]);

    if contains_byte(host, ':') {
        guard format_bracketed_ipv6_no_zone(host, orig.host) else {
            return new_opaque_origin();
        }
        return orig;
    }

    if !is_pure_ascii(host) {
        let trimmed_host, had_dot = strip_suffix(host, ".");
        guard uts46_to_ascii_domain(trimmed_host, orig.host) else { return new_opaque_origin(); }
        if had_dot {
            guard orig.host.try_push('.') else { return new_opaque_origin(); }
        }
        return orig;
    }
    guard orig.host.try_set(host) else { return new_opaque_origin(); }
    to_lower(orig.host[..]);
    return orig;
}

// ---- parsing factories and api ---------------------------------------------

const EMPTY_URL_BASE: Url = Url { valid: false, .. };

// Parses an absolute URL into a normalized Url. Schemes and hosts are
// lowercased, default ports are omitted, IPv6 literals use canonical
// compression (RFC 5952), and path dot-segments are normalized in place.
//
// Example:
//   raw_input = "https://example.com/path"
//   returns: Url { ... }, UrlParseError.None
fn parse_url(raw_input: const u8[:]) -> Url, UrlParseError {
    var out_url = Url { valid: false, .. };
    let err = parse_url_internal(raw_input, EMPTY_URL_BASE, false, out_url);
    return out_url, err;
}

// parse_url_with_base parses raw_input relative to base_url according to WHATWG URL resolution.
//
// If raw_input is an absolute URL, base_url is ignored. If raw_input is relative and base_url.valid
// is false, returns UrlParseError.RelativeWithoutBase.
//
// Example:
//   raw_input = "/path", base_url = Url { ... }
//   returns: Url { ... }, UrlParseError.None
// Defense(url-resolve-cap): Returns InputTooLong when base+relative exceeds 2048-byte URL buffer
// instead of truncating or aborting (RFC 3986 Section 5.2).
fn parse_url_with_base(raw_input: const u8[:], base_url: const Url&) -> Url, UrlParseError {
    var out_url = Url { valid: false, .. };
    let err = parse_url_internal(raw_input, base_url, base_url.valid, out_url);
    return out_url, err;
}

// new_url parses raw_input into a Url, returning a Url with .valid == false if parsing fails.
// Convenience factory for parse_url where the caller inspects url.valid directly.
fn new_url(raw_input: const u8[:]) -> Url {
    let parsed_url, err = parse_url(raw_input);
    return parsed_url;
}

// new_url parses raw_input relative to base_url, returning a Url with .valid == false if parsing fails.
fn new_url(raw_input: const u8[:], base_url: const Url&) -> Url {
    let parsed_url, err = parse_url_with_base(raw_input, base_url);
    return parsed_url;
}

// ---- url component accessors (ufcs friendly) -------------------------------

checkfree inline fn url_slice(url_val: const Url&, start_i: i32, end_i: i32) -> const u8[:] {
    let s = start_i as i64;
    let e = end_i as i64;
    guard url_val.valid && s >= 0 && e >= s && e <= url_val.href.len else { return ""; }
    return url_val.href[s..e];
}

fn href(url_val: const Url&) -> const u8[:] {
    guard url_val.valid else { return ""; }
    return url_val.href[..];
}

fn scheme(url_val: const Url&) -> const u8[:] {
    guard url_val.scheme_end > 0 else { return ""; }
    return url_slice(url_val, 0, url_val.scheme_end);
}

fn username(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.username_start, url_val.username_end);
}

fn password(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.password_start, url_val.password_end);
}

fn has_credentials(url_val: const Url&) -> bool {
    return username(url_val).len > 0 || password(url_val).len > 0;
}

fn hostname(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.host_start, url_val.host_end);
}

fn host(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.host_start, max(url_val.port_end, url_val.host_end));
}

fn port_str(url_val: const Url&) -> const u8[:] {
    guard url_val.port_start >= 0 && url_val.port_end > url_val.port_start else { return ""; }
    return url_slice(url_val, url_val.port_start + 1, url_val.port_end);
}

fn effective_port(url_val: const Url&) -> i32 {
    guard url_val.valid else { return -1; }
    if url_val.port >= 0 { return url_val.port; }
    let scheme_str = scheme(url_val);
    if scheme_str == "http" || scheme_str == "ws" { return 80; }
    if scheme_str == "https" || scheme_str == "wss" { return 443; }
    if scheme_str == "ftp" { return 21; }
    return -1;
}

fn pathname(url_val: const Url&) -> const u8[:] {
    guard url_val.valid && url_val.pathname_start >= 0 && url_val.pathname_end >= url_val.pathname_start else {
        return if url_val.is_special { "/" } else { "" };
    }
    return url_slice(url_val, url_val.pathname_start, url_val.pathname_end);
}

fn search(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.search_start, url_val.search_end);
}

fn hash(url_val: const Url&) -> const u8[:] {
    return url_slice(url_val, url_val.hash_start, url_val.hash_end);
}

fn is_special(url_val: const Url&) -> bool {
    return url_val.valid && url_val.is_special;
}

fn is_http_or_https(url_val: const Url&) -> bool {
    guard url_val.valid else { return false; }
    let scheme_str = scheme(url_val);
    return scheme_str == "http" || scheme_str == "https";
}

fn is_secure_scheme(url_val: const Url&) -> bool {
    guard url_val.valid else { return false; }
    let scheme_str = scheme(url_val);
    return scheme_str == "https" || scheme_str == "wss";
}

// Returns true when all bytes are ASCII VCHAR excluding `\` and `"`.
fn is_valid_http_target_uri_chars(s: const u8[:]) -> bool {
    for b in s {
        guard b != '\\' && b != '"' && is_ascii_vchar(b) else { return false; }
    }
    return true;
}

// Normalizes an HTTP target URI host: RFC 5952-compresses IPv6 literals and strips ZoneIDs (RFC 6874 §4).
fn normalize_target_uri_host(raw_host: const u8[:], host_out: u8[..256]&) -> bool {
    host_out.clear();
    if raw_host.len >= 2 && raw_host[0] == '[' && raw_host[^1..][0] == ']' {
        return format_bracketed_ipv6_no_zone(raw_host, host_out);
    }
    if !is_pure_ascii(raw_host) {
        return uts46_to_ascii_domain(raw_host, host_out);
    }
    guard raw_host.len <= host_out.cap else { return false; }
    to_lower_ascii(raw_host, host_out);
    return true;
}

// Formats a validated HTTP/HTTPS UrlView into `out` with lowercase scheme/host, normalized dot-segments,
// and default port stripped.
fn format_http_target_uri<B>(is_https: bool, view: const UrlView&, out: B&) -> bool {
    let raw_path: const u8[:] = if view.pathname.len > 0 { view.pathname } else { "/" };
    guard is_valid_http_target_uri_chars(view.host) && is_valid_http_target_uri_chars(raw_path) else {
        return false;
    }

    var norm_path: u8[..2048] = [];
    guard normalize_url_path(raw_path, norm_path) else { return false; }
    let path_slice = norm_path[..];

    var host_lower: u8[..256] = [];
    guard normalize_target_uri_host(view.host, host_lower) else { return false; }
    let default_port: i32 = if is_https { 443 } else { 80 };
    var port_buf: u8[..8] = [];
    if view.port >= 0 && view.port != default_port {
        guard view.port <= 65535 else { return false; }
        port_buf.push(':');
        format_u32_dec(view.port as u32, port_buf);
    }

    // Defense(target-uri-tx): Check remaining capacity (cap - len) and roll back to saved_len on failure.
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let scheme_str: const u8[:] = if is_https { "https://" } else { "http://" };
    let total_len = add_sat_i64(
        add_sat_i64(scheme_str.len, host_lower.len),
        add_sat_i64(port_buf.len, path_slice.len),
    );
    guard out.len <= out.cap && total_len <= out.cap - out.len else { return false; }
    guard out.try_append(scheme_str) &&
          out.try_append(host_lower[..]) &&
          out.try_append(port_buf[..]) &&
          out.try_append(path_slice) else {
        return false;
    }
    committed = true;
    return true;
}

// Normalizes an HTTP/HTTPS target URI by lowercasing scheme and host, removing default ports
// (:80 for http, :443 for https), and stripping query and fragment components (RFC 9449 §4.2).
// Rejects userinfo (`@`), malformed authorities/ports, backslashes, double quotes, spaces, and controls.
fn normalize_http_target_uri<B>(raw_uri: const u8[:], out: B&) -> bool {
    out.clear();
    let is_https = starts_with_fold(raw_uri, "https://");
    guard is_https || starts_with_fold(raw_uri, "http://") else { return false; }
    let scheme_len: i64 = if is_https { 8 } else { 7 };
    guard raw_uri.len > scheme_len && raw_uri[scheme_len] != '/' else { return false; }

    let after_scheme = raw_uri[scheme_len..];
    let auth_end = find_any(after_scheme, URL_AUTH_SPECIAL_DELIM_SET);
    let auth_slice = if auth_end >= 0 && auth_end <= after_scheme.len {
        after_scheme[..auth_end]
    } else {
        after_scheme
    };
    guard !contains_byte(auth_slice, '@') else { return false; }

    let view, err = parse_url_view(raw_uri);
    guard err == UrlParseError.None && view.host.len > 0 && view.host.len <= 253 else {
        return false;
    }
    return format_http_target_uri(is_https, view, out);
}
