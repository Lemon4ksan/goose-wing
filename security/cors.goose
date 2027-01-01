// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Cross-Origin Resource Sharing (CORS) Policy Engine ===
//
// Module map:
//   policy config -> add_allowed_origin / validate_cors_policy
//   origin/header -> match_cors_origin_pattern / is_origin_allowed
//   HTTP exchange -> evaluate_cors / verify_client_cors_response
//
// Usage:
//   var policy = security::CorsPolicy { .. };
//   let _ = security::add_allowed_origin(policy, "https://*.example.com");
//   let res = security::evaluate_cors(policy, req, resp);

// Cross-Origin Resource Sharing (CORS) policy engine.
namespace wing_security;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import .policy_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security_internal = wing_security_internal;

// Outcome returned by `evaluate_cors` (and internally by `validate_cors_preflight_headers`).
// Note: `evaluate_cors` sets `res.status_code = 403` only for `RejectedOrigin` when
// `policy.reject_non_matching_origin` is true; callers handle status codes for other rejections.
enum CorsResult {
    // Request had no `Origin` header (or an empty `Origin` when `reject_non_matching_origin` is
    // false). Not a CORS request; `Vary: Origin` is still added for non-wildcard policies.
    NoCors,
    // Non-preflight request whose `Origin` matched policy; `Access-Control-Allow-Origin` (and
    // optional credentials/expose headers) were populated on `res`.
    AllowedActual,
    // `OPTIONS` preflight with `Access-Control-Request-Method` passed origin, method, and
    // requested-header checks; preflight response headers were populated on `res`.
    AllowedPreflight,
    // `Origin` header was missing uniqueness, contained a comma, was empty with
    // `reject_non_matching_origin = true`, or did not match `policy.allowed_origins`.
    RejectedOrigin,
    // Preflight `Access-Control-Request-Method` was duplicate, empty, invalid, or not allowed by
    // `policy.allowed_methods` (also returned if duplicate ACRM appeared on a non-OPTIONS request).
    RejectedPreflightMethod,
    // Preflight `Access-Control-Request-Headers` contained an invalid or disallowed header token.
    RejectedPreflightHeaders,
    // `validate_cors_policy(policy)` failed (for example, `'*'` or `'null'` with credentials,
    // `max_age_sec < -1`, or invalid token lists). No allow headers were written.
    InvalidConfig,
}

struct CorsPolicy {
    allow_credentials:          bool            = false,
    reject_non_matching_origin: bool            = false,
    allowed_origins:            u8[..128][..16] = [],
    allowed_methods:            u8[..128]       = "GET, POST, PUT, DELETE, PATCH, OPTIONS, QUERY",
    allowed_headers:            u8[..256]       = "Content-Type, Authorization, X-Requested-With, X-API-Key",
    expose_headers:             u8[..256]       = "Content-Length, X-Trace-Id, RateLimit-Limit, RateLimit-Reset",
    max_age_sec:                i64             = 86400, // 24 hours preflight cache
}

struct ClientCorsVerifyOptions {
    tainted_origin:      bool = false,
    include_credentials: bool = false,
}

// Appends an allowed origin pattern to the CORS policy.
// Defense(cors-wildcard-lws): Trims LWS before storing and matching '*' / 'null' origin patterns
// and rejects empty patterns so slots are not wasted or bypassed.
fn add_allowed_origin(policy: CorsPolicy&, origin_pattern: const u8[:]) -> bool {
    let trimmed = origin_pattern.trim_lws();
    guard trimmed.len > 0 else { return false; }
    var entry: u8[..128] = [];
    guard entry.try_set(trimmed) else { return false; }
    return policy.allowed_origins.try_push(entry);
}

// Matches origin against a pattern with strict scheme and subdomain enforcement:
// E.g. pattern "https://*.example.com" matches "https://app.example.com",
// but REJECTS "http://app.example.com", "https://evil.com", "https://notexample.com".
//
// Example:
//   candidate = "https://api.example.com", pattern = "https://*.example.com"
//   returns: true
fn match_cors_origin_pattern(candidate: const u8[:], pattern: const u8[:]) -> bool {
    let cand = candidate.trim_lws();
    let pat = pattern.trim_lws();
    guard cand.len > 0 && pat.len > 0 else { return false; }

    // RFC 6454 / Fetch §3.2.2: Opaque origin "null" MUST NOT match wildcard '*' or subdomain patterns
    if cand.eq_ascii_fold("null") {
        return pat.eq_ascii_fold("null");
    }

    if pat == "*" || cand.eq_ascii_fold(pat) {
        return true;
    }

    // Protocol-specific wildcard: check scheme prefix up to "://"
    let cand_scheme, cand_rest, cand_ok = cand.split_once("://");
    let pat_scheme, pat_rest, pat_ok = pat.split_once("://");
    guard cand_ok && pat_ok else { return false; }
    guard cand_scheme.eq_ascii_fold(pat_scheme) else { return false; }

    return security_internal::match_cors_wildcard_host(cand_rest, pat_rest);
}

// Validates whether the incoming Origin is permitted under policy.
fn is_origin_allowed(policy: const CorsPolicy&, origin_str: const u8[:]) -> bool {
    let clean_origin = origin_str.trim_lws();
    guard clean_origin.len > 0 else { return false; }

    // Disallow "null" origin when credentials are enabled (RFC 6454 / Fetch §3.2.2)
    if policy.allow_credentials && clean_origin.eq_ascii_fold("null") {
        return false;
    }

    for &orig in policy.allowed_origins {
        let pat = orig[..].trim_lws();
        if policy.allow_credentials && pat == "*" {
            continue;
        }
        if match_cors_origin_pattern(clean_origin, pat) {
            return true;
        }
    }
    return false;
}

// Validates policy configuration invariants (Fetch §3.2.2 forbids '*' or 'null' with allow_credentials).
fn validate_cors_policy(policy: const CorsPolicy&) -> bool {
    guard policy.max_age_sec >= -1 else { return false; }
    if policy.allow_credentials {
        for &orig in policy.allowed_origins {
            let pat = orig[..].trim_lws();
            if pat == "*" || pat.eq_ascii_fold("null") {
                return false;
            }
        }
    }
    let allow_wild = !policy.allow_credentials;
    return security_internal::validate_cors_token_list(policy.allowed_methods[..], allow_wild) &&
        security_internal::validate_cors_token_list(policy.allowed_headers[..], allow_wild) &&
        security_internal::validate_cors_token_list(policy.expose_headers[..], allow_wild);
}

// Injects Vary: Origin header on dynamic CORS responses (RFC 9111 / WHATWG Fetch §3.2.4).
inline fn apply_cors_vary_header<Res>(res: Res&) {
    if res.headers.append_known_vary(rfc::HEADER_ORIGIN) {
        return;
    }
    security_internal::merge_response_vary_tokens(res.headers, rfc::HEADER_ORIGIN);
}

// Checks whether all comma-separated tokens in `requested_list` are present in `allowed_list` (WHATWG Fetch §3.2.3).
fn are_cors_request_headers_allowed(
    allowed_list:   const u8[:],
    requested_list: const u8[:],
    allow_wildcard: bool = true,
) -> bool {
    var saw_token = false;
    var tok_iter = goose_core::make_byte_tokenizer(requested_list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let tok = item.trim_lws();
        guard security_internal::is_valid_cors_token(tok) else { return false; }
        saw_token = true;
        let safelisted = tok.eq_ascii_fold("accept") ||
            tok.eq_ascii_fold("accept-language") ||
            tok.eq_ascii_fold("content-language");
        let can_use_wildcard = allow_wildcard && !tok.eq_ascii_fold("authorization");
        if !safelisted && !security_internal::header_list_has_token(allowed_list, tok, can_use_wildcard) {
            return false;
        }
    }
    return saw_token;
}

fn verify_client_cors_values(
    acao:           const u8[:],
    acac:           const u8[:],
    request_origin: const u8[:],
    opts:           ClientCorsVerifyOptions,
) -> bool {
    guard acao.len > 0 && !acao.contains_byte(',') else { return false; }
    let expected_origin = if opts.tainted_origin { "null" } else { request_origin.trim_lws() };
    if opts.include_credentials {
        return acao != "*" && acao == expected_origin && acac == "true";
    }
    return acao == "*" || acao == expected_origin;
}

// Validates an inbound HTTP response against WHATWG Fetch §4.9 CORS protocol check on the client side.
// Use `verify_client_cors_response_spill` instead when headers may have spilled into an OverflowArena.
fn verify_client_cors_response<H>(
    resp_headers:   const H&,
    request_origin: const u8[:],
    opts:           ClientCorsVerifyOptions = ClientCorsVerifyOptions { .. },
) -> bool {
    let acao, acao_unique = security_internal::find_unique_cors_header(
        resp_headers,
        rfc::HEADER_ACCESS_CONTROL_ALLOW_ORIGIN,
    );
    guard acao_unique else { return false; }
    var acac = resp_headers.raw_buf[..0];
    if opts.include_credentials {
        let acac_val, acac_unique = security_internal::find_unique_cors_header(
            resp_headers,
            rfc::HEADER_ACCESS_CONTROL_ALLOW_CREDENTIALS,
        );
        guard acac_unique else { return false; }
        acac = acac_val;
    }
    return verify_client_cors_values(acao, acac, request_origin, opts);
}

// Validates an inbound HTTP response (including OverflowArena headers) against WHATWG Fetch §4.9 CORS rules.
fn verify_client_cors_response_spill<H, A>(
    resp_headers:   const H&,
    arena:          const A&,
    request_origin: const u8[:],
    opts:           ClientCorsVerifyOptions = ClientCorsVerifyOptions { .. },
) -> bool {
    let acao, acao_unique = security_internal::find_unique_cors_header_spill(
        resp_headers,
        arena,
        rfc::HEADER_ACCESS_CONTROL_ALLOW_ORIGIN,
    );
    guard acao_unique else { return false; }
    var acac = resp_headers.raw_buf[..0];
    if opts.include_credentials {
        let acac_val, acac_unique = security_internal::find_unique_cors_header_spill(
            resp_headers,
            arena,
            rfc::HEADER_ACCESS_CONTROL_ALLOW_CREDENTIALS,
        );
        guard acac_unique else { return false; }
        acac = acac_val;
    }
    return verify_client_cors_values(acao, acac, request_origin, opts);
}

inline fn is_wildcard_cors_policy(policy: const CorsPolicy&) -> bool {
    return !policy.allow_credentials && security_internal::has_wildcard_origin(policy);
}

fn validate_cors_preflight_headers<Req>(
    policy:     const CorsPolicy&,
    req:        const Req&,
    req_method: const u8[:],
    allow_wild: bool,
) -> CorsResult {
    guard req_method.len > 0 && security_internal::is_valid_cors_token(req_method) &&
        security_internal::header_list_has_token(policy.allowed_methods[..], req_method, allow_wild) else {
        return CorsResult.RejectedPreflightMethod;
    }
    for &e in req.headers.entries {
        guard req.headers.entry_name(e).eq_ascii_fold(rfc::HEADER_ACCESS_CONTROL_REQUEST_HEADERS) else { continue; }
        let hdr_line = req.headers.entry_value(e).trim_lws();
        if hdr_line.len > 0 &&
            !are_cors_request_headers_allowed(policy.allowed_headers[..], hdr_line, allow_wild) {
            return CorsResult.RejectedPreflightHeaders;
        }
    }
    return CorsResult.AllowedPreflight;
}

// Evaluates CORS rules against request Origin and populates response headers.
// Returns CorsResult indicating whether the request was allowed, preflighted, or rejected.
// Wildcard '*' origin is disallowed when allow_credentials is true.
fn evaluate_cors<Req, Res>(policy: const CorsPolicy&, req: const Req&, res: Res&) -> CorsResult {
    let is_wild = is_wildcard_cors_policy(policy);
    if !req.headers.has_header(rfc::HEADER_ORIGIN) {
        if !is_wild { apply_cors_vary_header(res); }
        return CorsResult.NoCors;
    }
    let origin, origin_unique = security_internal::find_unique_cors_header(req.headers, rfc::HEADER_ORIGIN);
    guard origin_unique && !origin.contains_byte(',') else {
        if !is_wild { apply_cors_vary_header(res); }
        if policy.reject_non_matching_origin { res.status_code = rfc::STATUS_FORBIDDEN; }
        return CorsResult.RejectedOrigin;
    }
    guard origin.len > 0 else {
        if !is_wild { apply_cors_vary_header(res); }
        if policy.reject_non_matching_origin && req.headers.has_header(rfc::HEADER_ORIGIN) {
            res.status_code = rfc::STATUS_FORBIDDEN;
            return CorsResult.RejectedOrigin;
        }
        return CorsResult.NoCors;
    }
    guard validate_cors_policy(policy) else { return CorsResult.InvalidConfig; }
    guard is_origin_allowed(policy, origin) else {
        if !is_wild { apply_cors_vary_header(res); }
        if policy.reject_non_matching_origin { res.status_code = rfc::STATUS_FORBIDDEN; }
        return CorsResult.RejectedOrigin;
    }

    let req_method_hdr, acrm_unique = security_internal::find_unique_cors_header(
        req.headers, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD,
    );
    let has_acrm = req.headers.has_header(rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD);
    let is_preflight = req.method[..] == rfc::METHOD_OPTIONS && has_acrm;
    if !acrm_unique || is_preflight {
        if !is_wild { apply_cors_vary_header(res); }
        if req.method[..] == rfc::METHOD_OPTIONS {
            security_internal::merge_response_vary_tokens(
                res.headers, "Access-Control-Request-Method, Access-Control-Request-Headers",
            );
        }
        guard acrm_unique else { return CorsResult.RejectedPreflightMethod; }
        let pf_res = validate_cors_preflight_headers(policy, req, req_method_hdr, !policy.allow_credentials);
        guard pf_res == CorsResult.AllowedPreflight else { return pf_res; }
    }

    let allow_origin_val = if is_wild { "*" } else { origin };
    res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin_val);
    if !is_wild { apply_cors_vary_header(res); }

    if policy.allow_credentials {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }

    if is_preflight {
        security_internal::apply_cors_preflight_headers(policy, res);
        return CorsResult.AllowedPreflight;
    }

    if policy.expose_headers.len > 0 {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_EXPOSE_HEADERS, policy.expose_headers[..]);
    }

    return CorsResult.AllowedActual;
}
