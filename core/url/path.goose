// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// URL percent-decoding and endpoint resolution.
namespace wing_core;

import std;

// Decodes two ASCII hex characters (`b1`, `b2`) from a `%XX` escape into 0..255, or -1 if invalid.
//
// Example:
//   b1 = '2', b2 = 'F' -> returns 47
inline fn decode_pct_byte(b1: u8, b2: u8) -> i32 {
    let hi = hex_digit_to_val(b1);
    let lo = hex_digit_to_val(b2);
    return if hi >= 0 && lo >= 0 { (hi << 4) | lo } else { -1 };
}

// Defense(pct-decode-cap): Checks capacity against decoded output bytes per push and clears out
// on overflow instead of rejecting raw inputs whose decoded length fits.
fn percent_decode<B>(input_bytes: const u8[:], out: B&) -> bool {
    out.clear();
    guard input_bytes.len > 0 else { return true; }
    if index_of_byte(input_bytes, '%') < 0 {
        return out.try_set(input_bytes);
    }
    var scan_idx: i64 = 0;
    let total = input_bytes.len;
    while scan_idx >= 0 && scan_idx < total {
        var decoded_char = input_bytes[scan_idx];
        var step: i64 = 1;
        if decoded_char == '%' && scan_idx + 2 < total {
            let dec = decode_pct_byte(input_bytes[scan_idx + 1], input_bytes[scan_idx + 2]);
            if dec >= 0 {
                decoded_char = dec as! u8;
                step = 3;
            }
        }
        guard out.try_push(decoded_char) else {
            out.clear();
            return false;
        }
        scan_idx += step;
    }
    return true;
}

// Strips ASCII control bytes (<= 0x1F, 0x7F) and converts `\` to `/` into `cleaned`.
//
// Example:
//   raw_path = "/a\\b\n/c", cleaned = []
//   returns: true, cleaned = "/a/b/c"
inline fn sanitize_url_path_bytes(raw_path: const u8[:], cleaned: u8[..2048]&) -> bool {
    for b in raw_path {
        if b <= 0x1F || b == 0x7F { continue; }
        let ch: u8 = if b == '\\' { '/' } else { b };
        guard cleaned.try_push(ch) else { return false; }
    }
    return true;
}

// Applies one URL path segment (`.`, `..`, `%2e` variants, or literal) to `out`.
inline fn apply_normalized_path_segment<B>(
    seg:          const u8[:],
    seg_starts:   i32[..512]&,
    out:          B&,
    last_was_dot: bool&,
) -> bool {
    if is_dot_segment(seg) {
        last_was_dot = true;
        return true;
    }
    if is_double_dot_segment(seg) {
        last_was_dot = true;
        if seg_starts.len > 0 {
            let pop_to = (seg_starts[seg_starts.len - 1] as i64) - 1;
            guard pop_to >= 0 && pop_to <= out.len else { return false; }
            out.resize(pop_to);
            seg_starts.pop();
        }
        return true;
    }
    last_was_dot = false;
    guard out.try_push('/') else { return false; }
    let cur_start = out.len as i32;
    return out.try_append(seg) && seg_starts.try_push(cur_start);
}

inline fn needs_trailing_path_slash(
    clean_slice:  const u8[:],
    out_slice:    const u8[:],
    saved_len:    i64,
    last_was_dot: bool,
) -> bool {
    guard out_slice.len > saved_len && out_slice.len > 0 else { return true; }
    let ended_slash = clean_slice.len > 0 && clean_slice[clean_slice.len - 1] == '/';
    guard last_was_dot || ended_slash else { return false; }
    return out_slice[out_slice.len - 1] != '/';
}

// Strips ASCII control bytes (<= 0x1F, 0x7F), treats '\' as '/' (WHATWG special-scheme path),
// and collapses `.`, `..`, and `%2e`-encoded dot segments into `out` (RFC 3986 Section 5.2.4).
// Always produces a path starting with `/`. Rolls back `out` on capacity overflow.
//
// Example:
//   raw_path = "/public/../admin/%2e/v1", out = []
//   returns: true, out = "/admin/v1"
fn normalize_url_path<B>(raw_path: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var cleaned: u8[..2048] = [];
    guard sanitize_url_path_bytes(raw_path, cleaned) else { return false; }

    let clean_slice: const u8[:] = cleaned[..];
    var seg_starts:   i32[..512]  = [];
    var last_was_dot: bool        = false;
    var rem:          const u8[:] = clean_slice;
    if rem.len > 0 && rem[0] == '/' { rem = rem[1..]; }
    loop {
        let seg, tail, has_slash = rem.split_once_byte('/');
        guard apply_normalized_path_segment(seg, seg_starts, out, last_was_dot) else {
            return false;
        }
        guard has_slash else { break; }
        rem = tail;
    }

    if needs_trailing_path_slash(clean_slice, out[..], saved_len, last_was_dot) {
        guard out.try_push('/') else { return false; }
    }
    committed = true;
    return true;
}

// Determines if this URL represents a file-system URL (scheme == "file").
fn is_file_url(url_val: const Url&) -> bool {
    return url_val.valid && scheme(url_val) == "file";
}

// Resolves an API endpoint against a base URL using Backend / Service semantics (API Client behavior).
// Unlike RFC 3986 reference resolution, the base URL's pathname is treated as a permanent route prefix
// (e.g. "/api" or "/v1") regardless of whether `base_url` ends with a trailing slash.
// Examples:
//   "http://example.com/api"  + "/v1"       -> "http://example.com/api/v1"
//   "http://example.com/api"  + "v1"        -> "http://example.com/api/v1"
//   "http://example.com/api/" + "/v1"       -> "http://example.com/api/v1"
//   "http://example.com/api"  + "/v1/users?p=1#top" -> "http://example.com/api/v1/users?p=1#top"
//   "http://example.com/api"  + "https://other.com/metrics" -> "https://other.com/metrics" (absolute URL override)
fn resolve_endpoint(base_url: const Url&, endpoint: const u8[:]) -> Url {
    let res_url, err = parse_endpoint(base_url, endpoint);
    return res_url;
}

inline fn find_scheme_colon(s: const u8[:]) -> i64 {
    for scan_idx in s.len {
        let char_byte = s[scan_idx];
        if char_byte == ':' { return scan_idx; }
        if char_byte == '/' || char_byte == '\\' || char_byte == '?' || char_byte == '#' { break; }
    }
    return -1;
}

inline fn find_query_or_hash_start(s: const u8[:]) -> i64 {
    let before_q, _, _ = partition_byte(s, '?');
    let before_h, _, _ = partition_byte(before_q, '#');
    return before_h.len;
}

inline fn strip_leading_slashes(s: const u8[:]) -> const u8[:] {
    for b, i in s {
        if b != '/' && b != '\\' { return s[i..]; }
    }
    return "";
}

inline fn append_endpoint_combined_path(
    base_url: const Url&,
    ep_str:   const u8[:],
    combined: u8[..2048]&,
) -> bool {
    let path_end = find_query_or_hash_start(ep_str);
    guard path_end >= 0 && path_end <= ep_str.len else { return false; }
    guard combined.try_append(pathname(base_url)) else { return false; }
    if !ends_with(combined[..], "/") {
        guard combined.try_push('/') else { return false; }
    }
    let prefix_len = collapse_repeats_in_place(combined[..], '/');
    combined.resize(prefix_len);
    return combined.try_append(strip_leading_slashes(ep_str[..path_end])) &&
        combined.try_append(ep_str[path_end..]);
}

// parse_endpoint resolves an API endpoint against base_url using API Client / Microservice semantics.
//
// Caller Contract & Nuances:
// - If endpoint is empty (""), returns an exact copy of base_url
//   without stripping existing fragments ('#') or query strings ('?').
// - If endpoint has an explicit scheme (e.g. "https://other.com/v1"),
//   it overrides base_url completely.
// - Unlike RFC 3986 reference resolution (which treats "/api/v1" as a file and strips
//   "v1" when joining a relative reference), parse_endpoint treats base_url path as
//   a permanent service mount prefix (e.g. "/api" + "/v1" -> "/api/v1").
// - Endpoints starting with "//" inherit scheme from base_url.
// - Endpoint queries and fragments are appended/merged cleanly
//   without delimiter corruption.
//
// Example:
//   base_url = "http://example.com/api", endpoint = "/v1/users?p=1"
//   returns: url with href "http://example.com/api/v1/users?p=1", err = UrlParseError.None
// Defense(url-scheme-fallback): Rejects malformed explicit-scheme URLs instead of joining them as
// relative paths and blocks CTL/space/file:port.
fn parse_endpoint(base_url: const Url&, endpoint: const u8[:]) -> Url, UrlParseError {
    guard base_url.valid else {
        return Url { valid: false, .. }, UrlParseError.RelativeWithoutBase;
    }

    guard endpoint.len <= 2048 else {
        return Url { valid: false, .. }, UrlParseError.InputTooLong;
    }

    var cleaned_endpoint: u8[..2048] = [];
    clean_input_string(endpoint, cleaned_endpoint);
    guard cleaned_endpoint.len > 0 else {
        return copy(base_url), UrlParseError.None;
    }

    let ep_str = cleaned_endpoint[..];

    // Delegate explicit-scheme endpoints through base resolution so same-scheme relative forms
    // (e.g. "https:evil.com/path") match WHATWG URL semantics instead of switching authorities.
    let colon_pos = find_scheme_colon(ep_str);
    if colon_pos > 0 && colon_pos <= ep_str.len && is_valid_scheme_slice(ep_str[..colon_pos]) {
        return parse_url_with_base(ep_str, base_url);
    }

    // Protocol-relative (//...) inherits scheme from base
    if ep_str.len >= 2 && ep_str[0] == '/' && ep_str[1] == '/' {
        return parse_url_with_base(ep_str, base_url);
    }

    // Hash-only (#frag) or Query-only (?query) delegates to reference resolution
    if ep_str[0] == '#' || ep_str[0] == '?' {
        return parse_url_with_base(ep_str, base_url);
    }

    var combined: u8[..2048] = [];
    guard append_endpoint_combined_path(base_url, ep_str, combined) else {
        return Url { valid: false, .. }, UrlParseError.InputTooLong;
    }
    return parse_url_with_base(combined[..], base_url);
}
