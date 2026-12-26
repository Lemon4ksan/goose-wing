// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === CORS Policy Internal Helpers ===
//
// Module map:
//   CORS helpers -> match_cors_wildcard_host / validate_cors_token_list / merge_response_vary_tokens
//   header scan  -> find_unique_cors_header[_spill] / apply_cors_preflight_headers
//
// Usage:
//   let ok = security_internal::is_valid_cors_token("content-type");

// Internal helpers for CORS origin/header policy validation.
namespace wing_security_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .cors;
import rfc.http;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security = wing_security;

// ---- CORS internal helpers -------------------------------------------------

// Validates characters in a CORS subdomain label sequence (RFC 1035 / WHATWG Fetch §3.2).
//
// Example:
//   sub = "stage.app"
//   returns: true
inline fn validate_cors_subdomain(sub: const u8[:]) -> bool {
    var prev_dot = false;
    let last_idx = goose_core::sub_sat_i64(sub.len, 1);
    for i in sub.len {
        let b = sub[i];
        if b == '.' {
            if prev_dot || i == 0 || i == last_idx { return false; }
            prev_dot = true;
        } else if b == '-' {
            if prev_dot || i == 0 || i == last_idx { return false; }
            let next_idx = i + 1;
            if next_idx < sub.len && sub[next_idx] == '.' { return false; }
            prev_dot = false;
        } else if goose_core::is_ascii_alphanumeric(b) {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return true;
}

// Verifies whether candidate host matches wildcard domain suffix "*.domain.tld".
//
// Example:
//   cand_rest = "api.example.com", pat_rest = "*.example.com"
//   returns: true
inline fn match_cors_wildcard_host(cand_rest: const u8[:], pat_rest: const u8[:]) -> bool {
    guard pat_rest.len >= 2 && pat_rest.starts_with_fold("*.") else { return false; }
    let domain_suffix = pat_rest[2..];
    guard domain_suffix.contains_byte('.') else { return false; }
    guard cand_rest.len > domain_suffix.len && cand_rest.ends_with_fold(domain_suffix) else { return false; }
    let prefix_len = goose_core::sub_sat_i64(cand_rest.len, domain_suffix.len);
    let dot_idx = goose_core::sub_sat_i64(prefix_len, 1);
    guard dot_idx > 0 && dot_idx < cand_rest.len && cand_rest[dot_idx] == '.' else { return false; }

    let sub = cand_rest[..dot_idx];
    return validate_cors_subdomain(sub);
}

fn has_wildcard_origin(policy: const security::CorsPolicy&) -> bool {
    guard policy.allowed_origins.len > 0 else { return false; }
    for &orig in policy.allowed_origins {
        if orig[..].trim_lws() == "*" {
            return true;
        }
    }
    return false;
}

inline fn is_valid_cors_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 else { return false; }
    for b in tok {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

inline fn validate_cors_token_list(list: const u8[:], allow_wildcard: bool) -> bool {
    guard list.trim_lws().len > 0 else { return true; }
    var tok_iter = goose_core::make_byte_tokenizer(list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let trimmed = item.trim_lws();
        if trimmed == "*" {
            guard allow_wildcard else { return false; }
            continue;
        }
        guard !trimmed.contains_byte('*') && is_valid_cors_token(trimmed) else { return false; }
    }
    return true;
}

inline fn header_list_has_token(
    header_val:     const u8[:],
    token:          const u8[:],
    allow_wildcard: bool = true,
) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(header_val, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let trimmed = item.trim_lws();
        if (allow_wildcard && trimmed == "*") || trimmed.eq_ascii_fold(token) {
            return true;
        }
    }
    return false;
}

inline fn headers_vary_has_token<H>(headers: const H&, token: const u8[:]) -> bool {
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(rfc::HEADER_VARY) else { continue; }
        if header_list_has_token(headers.entry_value(e), token) {
            return true;
        }
    }
    return false;
}

inline fn headers_vary_has_all_tokens<H>(headers: const H&, required_list: const u8[:]) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(required_list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let tok = item.trim_lws();
        if tok.len > 0 && !headers_vary_has_token(headers, tok) {
            return false;
        }
    }
    return true;
}

inline fn append_missing_vary_tokens<H>(
    headers:       const H&,
    required_list: const u8[:],
    merged:        u8[..2048]&,
) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(required_list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let tok = item.trim_lws();
        if tok.len == 0 || headers_vary_has_token(headers, tok) {
            continue;
        }
        if merged.len > 0 && !merged.try_append(", ") {
            return false;
        }
        guard merged.try_append(tok) else { return false; }
    }
    return true;
}

// Merges `required_list` tokens across all existing `Vary` header lines (RFC 9110 Section 12.5.5).
// Falls back to `Vary: *` if combined `Vary` value exceeds 2048 bytes.
fn merge_response_vary_tokens<H>(headers: H&, required_list: const u8[:]) {
    if headers_vary_has_all_tokens(headers, required_list) {
        return;
    }
    var merged: u8[..2048] = [];
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(rfc::HEADER_VARY) else { continue; }
        let val = headers.entry_value(e).trim_lws();
        guard val.len > 0 else { continue; }
        if merged.len > 0 && !merged.try_append(", ") {
            headers.set_header(rfc::HEADER_VARY, "*");
            return;
        }
        if !merged.try_append(val) {
            headers.set_header(rfc::HEADER_VARY, "*");
            return;
        }
    }
    if !append_missing_vary_tokens(headers, required_list, merged) {
        headers.set_header(rfc::HEADER_VARY, "*");
        return;
    }
    headers.set_header(rfc::HEADER_VARY, merged[..]);
}

fn apply_cors_preflight_headers<Res>(policy: const security::CorsPolicy&, res: Res&) {
    if policy.allowed_methods.len > 0 {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_METHODS, policy.allowed_methods[..]);
    }
    if policy.allowed_headers.len > 0 {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_HEADERS, policy.allowed_headers[..]);
    }
    if policy.max_age_sec > 0 {
        var age_str: u8[..32] = [];
        policy.max_age_sec.format_i64_dec(age_str);
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_MAX_AGE, age_str[..]);
    }
    res.status_code = rfc::STATUS_NO_CONTENT;
}

fn find_unique_cors_header<H>(headers: const H&, target_name: const u8[:]) -> const u8[:], bool {
    guard headers.has_header(target_name) else { return headers.raw_buf[..0], true; }
    var val = headers.raw_buf[..0];
    var seen = false;
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(target_name) else { continue; }
        guard !seen else { return headers.raw_buf[..0], false; }
        val = headers.entry_value(e).trim_lws();
        seen = true;
    }
    return val, true;
}

fn find_unique_cors_header_spill<H, A>(
    headers:     const H&,
    arena:       const A&,
    target_name: const u8[:],
) -> const u8[:], bool {
    var val = headers.raw_buf[..0];
    var seen = false;
    for i in headers.header_count_spill(arena) {
        let e, ok = headers.header_entry_at_spill(arena, i);
        guard ok && headers.entry_name_spill(arena, e).eq_ascii_fold(target_name) else { continue; }
        guard !seen else { return headers.raw_buf[..0], false; }
        val = headers.entry_value_spill(arena, e).trim_lws();
        seen = true;
    }
    return val, true;
}
