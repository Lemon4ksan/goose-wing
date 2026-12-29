// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === W3C Cross-Origin Isolation Engine (COOP, COEP, CORP) ===
//
// Module map:
//   header parse -> parse_coop / parse_coep / parse_corp
//   doc state    -> update_isolation_context / update_from_headers
//   enforcement  -> is_subresource_allowed / apply_strict_cross_origin_isolation
//
// Usage:
//   var ctx = security::CrossOriginIsolationContext { .. };
//   let ok = security::update_from_headers(ctx, resp.headers, "https://app.example");
//   let allow = security::is_subresource_allowed(ctx, "https://cdn.example", "cross-origin");

// W3C Cross-Origin Isolation Engine (COOP, COEP, CORP).
// Enforces HTML5 §7.2 Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy,
// and Cross-Origin-Resource-Policy for Spectre process sandboxing and secure context verification.
namespace wing_security;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import .fetch_policy_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security_internal = wing_security_internal;

// ---- Policy Enumerations -------------------------------------------------

// Parsed `Cross-Origin-Opener-Policy` directive (W3C HTML §7.2).
// Defaults to `UnsafeNone` in `CrossOriginIsolationContext`. `parse_coop` returns `UnsafeNone`
// for empty input and `Unknown` for unrecognized tokens or malformed SF parameters.
enum CoopPolicy {
    // Unrecognized token, duplicate comma-separated value, or invalid RFC 8941 SF parameter.
    // Does not grant cross-origin isolation.
    Unknown,
    // Default (`unsafe-none`): document shares a browsing context group with cross-origin popups.
    UnsafeNone,
    // `same-origin-allow-popups`: isolates from openers but retains references to opened popups.
    // Does not enable `is_cross_origin_isolated`.
    SameOriginAllowPopups,
    // `same-origin`: required together with `CoepPolicy.RequireCorp` or `Credentialless` to set
    // `is_cross_origin_isolated = true`.
    SameOrigin,
}

// Parsed `Cross-Origin-Embedder-Policy` directive (W3C HTML §7.2).
// Defaults to `UnsafeNone` in `CrossOriginIsolationContext`. `parse_coep` returns `UnsafeNone`
// for empty input and `Unknown` for unrecognized tokens or malformed SF parameters.
enum CoepPolicy {
    // Unrecognized token, duplicate comma-separated value, or invalid RFC 8941 SF parameter.
    // Does not enable `is_cross_origin_isolated`.
    Unknown,
    // Default (`unsafe-none`): cross-origin subresources load without explicit CORP/CORS opt-in.
    UnsafeNone,
    // `credentialless`: permits cross-origin no-cors loads without credentials in browsers.
    // Enables `is_cross_origin_isolated` when paired with `CoopPolicy.SameOrigin`. Note: local
    // `is_subresource_allowed` still rejects cross-origin resources without CORP under this mode.
    Credentialless,
    // `require-corp`: cross-origin subresources must opt in via CORP (`cross-origin`, or
    // `same-site` when scheme and eTLD+1/IPv6 checks pass). Enables `is_cross_origin_isolated`
    // when paired with `CoopPolicy.SameOrigin`.
    RequireCorp,
}

// Parsed `Cross-Origin-Resource-Policy` directive (W3C Fetch §4.5).
// Unlike COOP/COEP, empty input parses to `None` rather than `UnsafeNone`.
enum CorpPolicy {
    // Unrecognized token, duplicate comma-separated value, or invalid RFC 8941 SF parameter.
    // `is_subresource_allowed` fails closed and rejects cross-origin subresources with `Unknown`.
    Unknown,
    // No CORP header (or empty value). Allowed under `CoepPolicy.UnsafeNone`, rejected under
    // `RequireCorp` or `Credentialless` for cross-origin loads.
    None,
    // `same-origin`: blocks every cross-origin load even when COEP is `UnsafeNone`.
    SameOrigin,
    // `same-site`: permits loads from matching eTLD+1 (or exact IPv6 host); rejects HTTPS->HTTP
    // downgrades.
    SameSite,
    // `cross-origin`: explicitly permits cross-origin loads, including under strict COEP.
    CrossOrigin,
}

// ---- Context Model -------------------------------------------------------

struct CrossOriginIsolationContext {
    coop:                     CoopPolicy = CoopPolicy.UnsafeNone,
    coep:                     CoepPolicy = CoepPolicy.UnsafeNone,
    is_cross_origin_isolated: bool       = false,
    document_origin:          u8[..128]  = [],
}

// ---- Policy Parsers ------------------------------------------------------

// Parses Cross-Origin-Opener-Policy header value (W3C HTML §7.2).
//
// Example:
//   val = "same-origin; report-to=\"coop-ep\""
//   returns: CoopPolicy.SameOrigin
fn parse_coop(val: const u8[:]) -> CoopPolicy {
    let clean = security_internal::strip_sf_parameters(val);
    if clean.len == 0 { return CoopPolicy.UnsafeNone; }
    const for <N, V> in variants<CoopPolicy> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: CoopPolicy = v;
            return candidate;
        }
    }
    return CoopPolicy.Unknown;
}

// Parses Cross-Origin-Embedder-Policy header value (W3C HTML §7.2).
//
// Example:
//   val = "require-corp; report-to=\"coep-ep\""
//   returns: CoepPolicy.RequireCorp
fn parse_coep(val: const u8[:]) -> CoepPolicy {
    let clean = security_internal::strip_sf_parameters(val);
    if clean.len == 0 { return CoepPolicy.UnsafeNone; }
    const for <N, V> in variants<CoepPolicy> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: CoepPolicy = v;
            return candidate;
        }
    }
    return CoepPolicy.Unknown;
}

// Parses Cross-Origin-Resource-Policy header value (W3C Fetch §4.5).
//
// Example:
//   val = "same-origin"
//   returns: CorpPolicy.SameOrigin
fn parse_corp(val: const u8[:]) -> CorpPolicy {
    let clean = security_internal::strip_sf_parameters(val);
    if clean.len == 0 { return CorpPolicy.None; }
    const for <N, V> in variants<CorpPolicy> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: CorpPolicy = v;
            return candidate;
        }
    }
    return CorpPolicy.Unknown;
}

// Extracts host from an origin or URL string (RFC 3986 §3.2.2).
//
// Example:
//   origin_or_url = "https://example.com:8080/path"
//   returns: "example.com"
// Defense(origin-authority-parse): Requires http(s)://, forbids '@' and '\' in authority, and
// requires IPv6 ']' to be followed only by end-of-authority or ':port'.
fn extract_hostname_from_origin(origin_or_url: const u8[:]) -> const u8[:] {
    var s = origin_or_url.trim_lws();
    if s.starts_with_fold("https://") && s.len >= 8 {
        s = s[8..];
    } else if s.starts_with_fold("http://") && s.len >= 7 {
        s = s[7..];
    } else {
        return "";
    }
    let delim = goose_core::find_byteset(s, "/?#");
    let auth = if delim >= 0 && delim <= s.len { s[..delim] } else { s };
    guard auth.len > 0 && !auth.contains_byte('@') && !auth.contains_byte('\\') else { return ""; }

    if auth[0] == '[' {
        let close_idx = auth.index_of_byte(']');
        guard close_idx > 1 && close_idx < auth.len else { return ""; }
        guard security_internal::is_valid_ipv6_bracket_body(auth[1..close_idx]) else {
            return "";
        }
        let end_bracket = goose_core::add_sat_i64(close_idx, 1);
        guard end_bracket > 0 && end_bracket <= auth.len else { return ""; }
        if end_bracket < auth.len {
            let port_start = goose_core::add_sat_i64(end_bracket, 1);
            guard port_start >= 0 && port_start <= auth.len else { return ""; }
            let port_part = auth[port_start..];
            guard auth[end_bracket] == ':' && security_internal::is_valid_origin_port(port_part) else {
                return "";
            }
        }
        return auth[..end_bracket];
    }
    let colon_idx = auth.index_of_byte(':');
    if colon_idx >= 0 {
        guard colon_idx > 0 && colon_idx < auth.len else { return ""; }
        let port_start = goose_core::add_sat_i64(colon_idx, 1);
        guard port_start >= 0 && port_start <= auth.len else { return ""; }
        let port_part = auth[port_start..];
        guard security_internal::is_valid_origin_port(port_part) else { return ""; }
        let host_part = auth[..colon_idx];
        guard security_internal::is_valid_reg_hostname(host_part) else { return ""; }
        return host_part;
    }
    guard security_internal::is_valid_reg_hostname(auth) else { return ""; }
    return auth;
}

// ---- Context Lifecycle & Subresource Verification ------------------------

// Updates isolation context from document response headers and computes crossOriginIsolated status.
fn update_isolation_context(
    ctx:             CrossOriginIsolationContext&,
    coop_header:     const u8[:],
    coep_header:     const u8[:],
    document_origin: const u8[:],
) -> bool {
    guard ctx.document_origin.try_set(document_origin) else { return false; }
    ctx.coop = parse_coop(coop_header);
    ctx.coep = parse_coep(coep_header);

    // Context is cross-origin isolated if:
    // COOP is same-origin AND COEP is require-corp or credentialless (W3C HTML §7.2)
    let is_corp = ctx.coep == CoepPolicy.RequireCorp || ctx.coep == CoepPolicy.Credentialless;
    ctx.is_cross_origin_isolated = ctx.coop == CoopPolicy.SameOrigin && is_corp;
    return true;
}

// Updates isolation context directly from a HeaderMap (RFC 9110 / W3C HTML §7.2).
fn update_from_headers<H>(
    ctx:             CrossOriginIsolationContext&,
    headers:         const H&,
    document_origin: const u8[:],
) -> bool {
    let coop = headers.get_header(rfc::HEADER_CROSS_ORIGIN_OPENER_POLICY);
    let coep = headers.get_header(rfc::HEADER_CROSS_ORIGIN_EMBEDDER_POLICY);
    return update_isolation_context(ctx, coop, coep, document_origin);
}

// Checks whether a subresource response is permitted to load under the active parent context (WHATWG Fetch §4.5).
fn is_subresource_allowed(
    ctx:                     const CrossOriginIsolationContext&,
    subresource_origin:      const u8[:],
    subresource_corp_header: const u8[:],
) -> bool {
    let raw_doc = ctx.document_origin[..].trim_lws();
    let raw_sub = subresource_origin.trim_lws();
    let norm_doc = extract_origin_from_url(raw_doc);
    let norm_sub = extract_origin_from_url(raw_sub);
    let doc_orig = if norm_doc.len > 0 { norm_doc } else { raw_doc };
    let sub_orig = if norm_sub.len > 0 { norm_sub } else { raw_sub };
    let doc_valid = norm_doc.len > 0 && !raw_doc.eq_ascii_fold("null");
    let sub_valid = norm_sub.len > 0 && !raw_sub.eq_ascii_fold("null");
    let is_same_origin = doc_valid && sub_valid && doc_orig.eq_ascii_fold(sub_orig);
    guard !is_same_origin else { return true; }

    let corp = parse_corp(subresource_corp_header);
    guard corp != CorpPolicy.SameOrigin && corp != CorpPolicy.Unknown else { return false; }

    if corp == CorpPolicy.SameSite {
        // WHATWG Fetch §4.5.7: Both origins must have a scheme, and if document_origin is https,
        // subresource must also be https.
        let doc_is_https = doc_orig.starts_with_fold("https://");
        let doc_is_http = doc_orig.starts_with_fold("http://");
        let sub_is_https = sub_orig.starts_with_fold("https://");
        let sub_is_http = sub_orig.starts_with_fold("http://");
        guard (doc_is_https || doc_is_http) && (sub_is_https || sub_is_http) else { return false; }
        guard !doc_is_https || sub_is_https else { return false; }

        let doc_host = extract_hostname_from_origin(doc_orig);
        let sub_host = extract_hostname_from_origin(sub_orig);
        guard doc_host.len > 0 && sub_host.len > 0 else { return false; }
        if doc_host[0] == '[' || sub_host[0] == '[' {
            return doc_host.eq_ascii_fold(sub_host);
        }
        var doc_etld: u8[..128] = [];
        var sub_etld: u8[..128] = [];
        url::extract_etld_plus_one(doc_host, doc_etld);
        url::extract_etld_plus_one(sub_host, sub_etld);
        return doc_etld.len > 0 && sub_etld.len > 0 && doc_etld[..].eq_ascii_fold(sub_etld[..]);
    }

    if ctx.coep == CoepPolicy.RequireCorp || ctx.coep == CoepPolicy.Credentialless {
        return corp == CorpPolicy.CrossOrigin;
    }

    return true;
}

// Injects strict same-origin COOP, require-corp COEP, and same-origin CORP headers.
fn apply_strict_cross_origin_isolation<Res>(res: Res&) {
    res.headers.set_header(
        rfc::HEADER_CROSS_ORIGIN_OPENER_POLICY,
        security_internal::wire_token(default<CoopPolicy.SameOrigin>()),
    );
    res.headers.set_header(
        rfc::HEADER_CROSS_ORIGIN_EMBEDDER_POLICY,
        security_internal::wire_token(default<CoepPolicy.RequireCorp>()),
    );
    res.headers.set_header(
        rfc::HEADER_CROSS_ORIGIN_RESOURCE_POLICY,
        security_internal::wire_token(default<CorpPolicy.SameOrigin>()),
    );
}
