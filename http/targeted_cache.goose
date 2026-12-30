// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9213: Targeted HTTP Cache-Control.
// Zero-allocation parser and precedence evaluator for CDN-Cache-Control and targeted cache headers.
// === Targeted Cache-Control (http/targeted_cache.goose, RFC 9213) ===
//
//   <target>-Cache-Control > CDN-Cache-Control > Cache-Control
//     -> check_target_cache_control / parse_targeted_cache_control_headers
//
// Usage:
//   let cc = http::parse_targeted_cache_control_headers(resp.headers, "cdn");
// ===
namespace wing_http;

import std;
import core;
import http.headers;
import http.sfv;
import http.cache.cache_control;
import http.ext_internal;

namespace http_internal = wing_http_internal;

// RFC 9213 Section 2.2: Cache Behavior - Match `<target_name>-cache-control` first for bare
// target prefixes so unrelated headers (e.g. `Fastly: enabled`) cannot shadow targeted directives.
fn check_target_cache_control(
    map:         const HeaderMap&,
    target_name: const u8[:],
    cc:          CacheControl&,
) -> bool {
    guard target_name.len > 0 && !target_name.eq_ascii_fold("cdn") &&
          !target_name.eq_ascii_fold("cdn-cache-control") &&
          !target_name.eq_ascii_fold("cache-control") else {
        return false;
    }
    let is_full_hdr = target_name.ends_with_fold("-cache-control") ||
        target_name.eq_ascii_fold("surrogate-control");
    if is_full_hdr && is_valid_header_name(target_name) && has_header(map, target_name) {
        if http_internal::parse_named_cache_control(map, target_name, cc) {
            return true;
        }
    }
    if !target_name.ends_with_fold("-cache-control") && target_name.len <= 48 {
        var target_hdr: u8[..64] = [];
        guard target_hdr.try_append(target_name) && target_hdr.try_append("-cache-control") else {
            return false;
        }
        if http_internal::parse_named_cache_control(map, target_hdr[..], cc) {
            return true;
        }
    }
    if !is_full_hdr && target_name.contains_byte('-') &&
        is_valid_header_name(target_name) && has_header(map, target_name) {
        return http_internal::parse_named_cache_control(map, target_name, cc);
    }
    return false;
}

// Parses targeted Cache-Control headers (RFC 9213 Section 2).
// Precedence hierarchy per RFC 9213:
// 1. <target_name>-cache-control (e.g. "fastly-cache-control") if target_name is non-empty and not "cdn"
// 2. cdn-cache-control (RFC 9213 Section 2.1)
// 3. Fallback to standard cache-control (and Pragma fallback)
//
// Example:
//   target_name = "fastly", map has "Fastly-Cache-Control: max-age=60"
//   returns: cc with max_age=60
fn parse_targeted_cache_control_headers(
    map:         const HeaderMap&,
    target_name: const u8[:]              = "",
    opts:        CacheControlParseOptions = CacheControlParseOptions { .. },
) -> CacheControl {
    var cc = CacheControl { .. };

    // 1. Specific target header (e.g. "fastly-cache-control")
    if check_target_cache_control(map, target_name, cc) {
        return cc;
    }

    // 2. General CDN-Cache-Control (RFC 9213 Section 2.1)
    if target_name.len > 0 {
        if http_internal::parse_named_cache_control(map, "cdn-cache-control", cc) {
            return cc;
        }
    }

    // 3. Fallback to standard Cache-Control
    return parse_cache_control_headers(map, opts);
}
