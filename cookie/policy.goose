// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cookie security and isolation policy: SameSite, prefixes, and Origin-Bound Cookies
// (RFC 6265bis, CHIPS).
// ============================================================================
// Cookie Security & SameSite Policy (cookie/policy.goose, RFC 6265bis)
// ----------------------------------------------------------------------------
//   validate_security (__Secure-/__Host-/__Http-/Secure)
//   is_schemeful_same_site / is_sendable_for_samesite / can_set_for_context
//   site_for_cookies_from_url -> compute_site_for_cookies_with_ancestors
//
// Usage:
//   let ok = cookie::validate_security(c, cookie::SourceOptions { .. });
// ============================================================================
namespace wing_cookie;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .limits;
import .constants;
import .canonical;
import .psl;
import .parser;
import http.request;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;
namespace http = wing_http;

// ---- http method & origin trust --------------------------------------------

// Whether host is a local loopback origin (localhost, 127.0.0.1, ::1, [::1]).
// Browsers treat loopback origins as potentially trustworthy even over plain http://, so Secure
// cookies and __Host-/__Secure- prefixes are allowed during local development.
fn is_trustworthy_non_crypto_host(host: const u8[:]) -> bool {
    let clean_host = host.trim_byte('.').trim_byte('[').trim_byte(']');
    return clean_host.eq_ascii_fold("localhost") || clean_host == "127.0.0.1" || clean_host == "::1";
}

// ---- origin-bound adjustment -----------------------------------------------

// Rewrites source_port and source_scheme for local loopback origins (Chromium OBC).
fn wing_cookie_internal::adjust_origin_bound_cookies_on_insert(
    cookie_ref:        cookie::CanonicalCookie&,
    host:              const u8[:],
    port:              i32,
    is_secure_channel: bool,
) {
    if is_secure_channel {
        cookie_ref.source_scheme = cookie::SourceScheme.Secure;
        cookie_ref.source_port = if port > 0 { port } else { 443 };
        return;
    }

    if cookie::is_trustworthy_non_crypto_host(host) && cookie_ref.secure && (port == 80 || port <= 0) {
        cookie_ref.source_scheme = cookie::SourceScheme.Secure;
        cookie_ref.source_port = 443; // Automatic port rewrite
    } else {
        cookie_ref.source_scheme = cookie::SourceScheme.NonSecure;
        cookie_ref.source_port = if port > 0 { port } else { 80 };
    }
}

// ---- script api & prefix security validation -------------------------------

// Validates cookie names accessed from non-HTTP script APIs to prevent
// shadowing protected prefixes.
fn wing_cookie_internal::validate_script_cookie_name(name: const u8[:]) -> bool {
    if name.starts_with_fold("__http-") || name.starts_with_fold("__host-http-") {
        return false;
    }
    return true;
}

// Checks whether cookie_val satisfies browser insertion rules for prefixes (__Secure-, __Host-,
// __Http-, __Host-Http-), public-suffix domain rejection, HttpOnly script isolation, Partitioned
// (CHIPS), and SameSite=None requiring Secure (RFC 6265bis Section 5.6).
// Call this before accepting a cookie in isolation; jar.set_canonical_cookie calls it alongside
// can_set_for_context and overwrite protection.
fn validate_security(cookie_val: const CanonicalCookie&, opts: SourceOptions = SourceOptions { .. }) -> bool {
    let cookie_name = cookie_val.name[..];
    guard cookie_internal::is_valid_cookie_pair(cookie_name, cookie_val.value[..]) else {
        return false;
    }
    // Reject control characters in domain/path/value/name (HTAB allowed per RFC 6265bis Section 5.5)
    if cookie_internal::has_prohibited_ctl(cookie_name) ||
       cookie_internal::has_prohibited_ctl(cookie_val.value[..]) ||
       cookie_internal::has_prohibited_ctl(cookie_val.domain[..]) ||
       cookie_internal::has_prohibited_ctl(cookie_val.path[..]) {
        return false;
    }
    if cookie_val.domain.len > 0 && !cookie_internal::is_valid_domain_attr(cookie_val.domain[..]) {
        return false;
    }

    if !cookie_val.host_only && is_public_suffix_domain(cookie_val.domain[..]) {
        return false;
    }

    if !opts.is_http_api {
        if cookie_val.httponly { return false; } // Script cannot set HttpOnly
        if !cookie_internal::validate_script_cookie_name(cookie_name) { return false; }
    }

    let is_trustworthy = opts.url_is_secure || is_trustworthy_non_crypto_host(cookie_val.domain[..]);
    if cookie_val.secure && !is_trustworthy { return false; }

    // RFC 6265bis SameSite=None and CHIPS Partitioned both require Secure
    if cookie_val.same_site == SameSite.None && !cookie_val.secure { return false; }
    if cookie_val.partitioned {
        if !cookie_val.secure { return false; }
        if cookie_val.partition_key.len == 0
            || cookie_internal::has_prohibited_ctl(cookie_val.partition_key[..]) {
            return false;
        }
    }

    return cookie_internal::validate_security_prefixes(cookie_val, cookie_name, opts);
}

// ---- schemeful same-site engine --------------------------------------------

// Extracts a non-public-suffix site domain (registrable domain, IP literal, or local host) into `out`.
// Rejects empty/invalid hosts and bare known public suffixes (RFC 6265bis Section 5.2.1).
//
// Example:
//   host = "app.example.co.uk", out = []
//   returns: true, out = "example.co.uk"
fn wing_cookie_internal::extract_site_domain<B>(host: const u8[:], out: B&) -> bool {
    let db = cookie::PslDatabase { use_dafsa: true, .. };
    guard !db.is_known_public_suffix(host) else { return false; }
    var tmp: u8[..256] = [];
    db.extract_etld_plus_one(host, tmp);
    guard tmp.len > 0 else { return false; }
    return out.try_set(tmp[..]);
}

// Checks whether two URLs are schemefully same-site: both scheme and registrable domain (eTLD+1)
// must match. Unlike legacy schemeless same-site checks, http://example.com and https://example.com
// are cross-site. For checking a request URL against a whole frame-tree context, use
// is_first_party / is_request_same_site instead.
// Rejects bare public suffixes (for example, co.uk) so unrelated tenants are never grouped.
fn is_schemeful_same_site(scheme1: const u8[:], host1: const u8[:], scheme2: const u8[:], host2: const u8[:]) -> bool {
    guard scheme1.len > 0 && scheme1.eq_ascii_fold(scheme2) else { return false; }

    var etld1: u8[..256] = [];
    var etld2: u8[..256] = [];
    guard cookie_internal::extract_site_domain(host1, etld1) else { return false; }
    guard cookie_internal::extract_site_domain(host2, etld2) else { return false; }

    return etld1[..].eq_ascii_fold(etld2[..]);
}

// ---- request sendability evaluation ----------------------------------------

// Evaluates whether cookie_val may be sent on a request described by access (RFC 6265bis).
// Cross-site subresources (fetch, img, iframe) only send SameSite=None. Cross-site top-level
// navigations allow Lax on safe methods (GET/HEAD), block Strict, and grant Default/Unknown a
// 2-minute window for unsafe methods only when !access.had_cross_site_hop.
// Use can_set_for_context when deciding whether a Set-Cookie response may be stored.
// Defense(samesite-default-redirect): Requires !access.had_cross_site_hop before granting the
// 2-minute Lax-allowing-unsafe window to Default cookies; removing enables CSRF across cross-site
// 307/308 POST chains.
fn is_sendable_for_samesite(cookie_val: const CanonicalCookie&, access: AccessOptions, now_us: i64) -> bool {
    if access.is_same_site {
        return true;
    }

    // Cross-site subresources (fetch, img, iframe) block all SameSite cookies except None
    if !access.is_top_level_navigation {
        return cookie_val.same_site == SameSite.None;
    }

    // Top-level cross-site navigation
    return match cookie_val.same_site {
        Strict => false,
        Lax => access.is_safe_method,
        None => true,
        _ => {
            if access.is_safe_method {
                true
            } else {
                !access.had_cross_site_hop && cookie_internal::is_in_lax_allowing_unsafe_window(cookie_val, now_us)
            }
        },
    };
}

// Evaluates sendability under Origin-Bound Cookies (OBC) port isolation.
fn wing_cookie_internal::is_sendable_for_obc(
    cookie_val: const cookie::CanonicalCookie&,
    req_scheme: const u8[:],
    req_port:   i32,
    host:       const u8[:] = "",
) -> bool {
    let is_trustworthy = host.len > 0 && cookie::is_trustworthy_non_crypto_host(host);

    // Scheme check: Secure cookies require secure request scheme (or trustworthy non-crypto origin)
    if cookie_val.source_scheme == cookie::SourceScheme.Secure
        && !req_scheme.eq_ascii_fold("https") && !is_trustworthy {
        return false;
    }

    // Port check: applied to host-only cookies
    if cookie_val.host_only && cookie_val.source_port > 0 && req_port > 0 {
        if is_trustworthy {
            return true;
        }
        if cookie_val.source_port != req_port {
            return false;
        }
    }

    return true;
}

// ---- internal implementation helpers ---------------------------------------

fn wing_cookie_internal::validate_security_prefixes(
    cookie_val:  const cookie::CanonicalCookie&,
    cookie_name: const u8[:],
    opts:        cookie::SourceOptions,
) -> bool {
    guard cookie_internal::has_valid_prefix_attributes(cookie_val, cookie_name) else {
        return false;
    }
    if cookie_name.starts_with_fold("__host-http-") || cookie_name.starts_with_fold("__http-") {
        return opts.is_http_api && opts.url_is_secure;
    }
    if cookie_name.starts_with_fold("__host-") || cookie_name.starts_with_fold("__secure-") {
        return opts.url_is_secure;
    }
    return true;
}

// ---- site for cookies and navigation context -------------------------------

fn wing_cookie_internal::build_site_for_cookies(
    is_http: bool,
    scheme:  const u8[:],
    host:    const u8[:],
) -> http::SiteForCookies {
    var site = http::SiteForCookies { schemefully_same: true, is_null: false, .. };
    guard is_http && site.scheme.try_set(scheme)
        && cookie_internal::extract_site_domain(host, site.registrable_domain) else {
        return cookie::null_site_for_cookies();
    }
    return site;
}

// Builds a SiteForCookies from a raw URL string for first-party checks.
// Returns null_site_for_cookies() for non-HTTP(S) schemes, invalid hosts, or bare public suffixes.
// Use site_for_cookies_from_parsed_url if you already have a url::Url.
// Defense(cookie-psl-party): Rejects empty/dot/bare-PSL hosts and uppercase opaque schemes in
// first-party checks.
fn site_for_cookies_from_url(url: const u8[:]) -> http::SiteForCookies {
    let parsed = parse_canonical_cookie_url(url);
    return cookie_internal::build_site_for_cookies(
        cookie_internal::is_http_cookie_scheme(parsed.scheme[..]),
        parsed.scheme[..],
        parsed.host[..],
    );
}

// Builds a SiteForCookies from an already parsed url::Url (avoids reparsing the raw string).
fn site_for_cookies_from_parsed_url(url_val: const url::Url&) -> http::SiteForCookies {
    return cookie_internal::build_site_for_cookies(
        url_val.is_http_or_https(),
        url_val.scheme(),
        url_val.hostname(),
    );
}

// Returns the empty ("null") SiteForCookies representing a cross-site, sandboxed, or opaque context.
// Always fails is_first_party checks.
fn null_site_for_cookies() -> http::SiteForCookies {
    return http::SiteForCookies { is_null: true, schemefully_same: false };
}

fn format_site_for_cookies<B>(site: const http::SiteForCookies&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append("SiteForCookies: {site=") else { return false; }
    if site.is_null {
        guard out.try_append("null; schemefully_same=false}") else { return false; }
        committed = true;
        return true;
    }
    let same_str: const u8[:] = if site.schemefully_same { "true" } else { "false" };
    guard out.try_append(site.scheme[..]) && out.try_append("://") &&
        out.try_append(site.registrable_domain[..]) && out.try_append("; schemefully_same=") &&
        out.try_append(same_str) && out.try_push('}') else {
        return false;
    }
    committed = true;
    return true;
}

// Narrows site against an ancestor frame URL: turns site null if the frame uses a different
// registrable domain (or non-HTTP scheme), or sets schemefully_same = false on an http/https
// mismatch on the same eTLD+1.
fn compare_with_frame_tree_site_and_revise(site: http::SiteForCookies&, frame_url: const u8[:]) {
    guard !site.is_null else { return; }
    let frame_site = site_for_cookies_from_url(frame_url);

    if frame_site.is_null
        || !cookie_internal::is_http_cookie_scheme(site.scheme[..])
        || !site.registrable_domain[..].eq_ascii_fold(frame_site.registrable_domain[..]) {
        site = null_site_for_cookies();
        return;
    }

    if !site.scheme[..].eq_ascii_fold(frame_site.scheme[..]) {
        site.schemefully_same = false;
    }
}

// Computes SiteForCookies for a nested frame tree (RFC 6265bis Section 5.2.1).
// Returns null when is_sandboxed is true, or when any ancestor frame is invalid, non-HTTP(S), or
// on a different registrable domain (for example, an iframe from A inside B inside A).
// A same-domain http/https mismatch returns a non-null SiteForCookies with schemefully_same = false,
// so do not rely on is_null alone to detect schemefully cross-site ancestors.
fn compute_site_for_cookies_with_ancestors(
    top_url:       const u8[:],
    ancestor_urls: const u8[:][:],
    is_sandboxed:  bool = false,
) -> http::SiteForCookies {
    guard !is_sandboxed else {
        return null_site_for_cookies();
    }

    var top_site = site_for_cookies_from_url(top_url);
    guard !top_site.is_null else { return null_site_for_cookies(); }
    for a_url in ancestor_urls {
        compare_with_frame_tree_site_and_revise(top_site, a_url);
        if top_site.is_null {
            return null_site_for_cookies();
        }
    }
    return top_site;
}

// Checks whether req_url is first-party to site. When compute_schemefully is true (default),
// schemes must match (http != https) and site.schemefully_same must be true. Pass false only for
// legacy host-only comparisons.
fn is_first_party(site: const http::SiteForCookies&, req_url: const u8[:], compute_schemefully: bool = true) -> bool {
    guard !site.is_null && cookie_internal::is_http_cookie_scheme(site.scheme[..]) else { return false; }
    if compute_schemefully && !site.schemefully_same { return false; }

    let req_site = site_for_cookies_from_url(req_url);
    guard !req_site.is_null else { return false; }
    if !site.registrable_domain[..].eq_ascii_fold(req_site.registrable_domain[..]) {
        return false;
    }
    if compute_schemefully && !site.scheme[..].eq_ascii_fold(req_site.scheme[..]) {
        return false;
    }
    return true;
}

// Convenience wrapper calling is_first_party(site, req_url, true) for schemeful same-site checks.
fn is_request_same_site(site: const http::SiteForCookies&, req_url: const u8[:]) -> bool {
    return is_first_party(site, req_url, true);
}

// ---- Chromium net::CookieInclusionStatus codes -----------------------------

const wing_cookie_internal::EXCLUDE_UNKNOWN: i64 = 0;
const wing_cookie_internal::EXCLUDE_SAMESITE_STRICT: i64 = 1;
const wing_cookie_internal::EXCLUDE_SAMESITE_LAX: i64 = 2;
const wing_cookie_internal::EXCLUDE_SAMESITE_UNSPECIFIED_TREATED_AS_LAX: i64 = 3;
const wing_cookie_internal::EXCLUDE_SAMESITE_NONE_INSECURE: i64 = 4;

// SameSiteContextType classifies the relationship between the initiator/top-level site and the
// request or response URL.
// Compare with SameSite (constants.goose), which is the attribute declared on the cookie itself.
enum SameSiteContextType {
    // Request comes from a different site (or sandboxed/cross-site ancestor chain). Only
    // SameSite=None cookies may be sent or set in this context.
    CrossSite,
    // Same-site request arrived after an unsafe cross-site top-level navigation (for example, a
    // cross-site POST form submission). Lax and Strict are normally withheld on send, while
    // Default may still pass during its 2-minute window without cross-site redirect hops.
    SameSiteLaxMethodUnsafe,
    // Same-site request or safe top-level navigation (GET/HEAD) from another site. Withholds Strict
    // cookies on outgoing requests (allowing Lax and Default), while can_set_for_context still
    // permits Strict cookies when processing Set-Cookie responses.
    SameSiteLax,
    // Fully same-site context. All SameSite modes (Strict, Lax, Default, None) are permitted.
    SameSiteStrict,
}

// SameSiteCookieContext bundles SameSiteContextType with redirect and scheme flags for
// can_set_for_context and set_cookie_header.
struct SameSiteCookieContext {
    context_type:       SameSiteContextType = SameSiteContextType.CrossSite,
    schemefully_same:   bool                = true,
    is_reload:          bool                = false,
    had_cross_site_hop: bool                = false,
}

// Checks whether a Set-Cookie response may be stored in context (RFC 6265bis Section 5.5).
// Returns (exclusion_code, ok). On rejection, exclusion_code uses package-local constants
// (1=Strict, 2=Lax, 3=Default/unspecified treated as Lax, 4=SameSite=None over insecure channel),
// which do not match Chromium's CookieInclusionStatus::ExclusionReason numbers (5..8).
// On success it returns (0, true). Note that for SameSite.None this checks opts.is_secure_channel,
// not cookie_val.secure; pair it with validate_security for full attribute validation.
// Use is_sendable_for_samesite for outgoing requests instead of responses.
fn can_set_for_context(
    cookie_val: const CanonicalCookie&,
    context:    const SameSiteCookieContext&,
    opts:       InclusionOptions = InclusionOptions { .. },
) -> i64, bool {
    if cookie_val.same_site == SameSite.None && !opts.is_secure_channel {
        return cookie_internal::EXCLUDE_SAMESITE_NONE_INSECURE, false;
    }
    // Cross-site contexts cannot set SameSite cookies (RFC 6265bis Section 5.5 Step 19).
    guard context.context_type == SameSiteContextType.CrossSite else {
        return cookie_internal::EXCLUDE_UNKNOWN, true;
    }
    if cookie_val.same_site == SameSite.None {
        return cookie_internal::EXCLUDE_UNKNOWN, true;
    }
    let code = match cookie_val.same_site {
        Strict => cookie_internal::EXCLUDE_SAMESITE_STRICT,
        Lax => cookie_internal::EXCLUDE_SAMESITE_LAX,
        Default => cookie_internal::EXCLUDE_SAMESITE_UNSPECIFIED_TREATED_AS_LAX,
        _ => cookie_internal::EXCLUDE_UNKNOWN,
    };
    return code, false;
}
