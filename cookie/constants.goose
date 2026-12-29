// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cookie enumerations and attribute parsing (RFC 6265bis, CHIPS).
// ============================================================================
// Cookie Enumerations & Attribute Parsers (cookie/constants.goose)
// ----------------------------------------------------------------------------
//   SameSite / Priority / SourceScheme / DeleteCause
//     -> parse_same_site / parse_priority / same_site_to_string
//
// Usage:
//   let mode = cookie::parse_same_site("Lax");
//   let prio = cookie::parse_priority("High");
// ============================================================================
namespace wing_cookie;

import std;
import core;

namespace cookie = wing_cookie;

// SameSite controls when a client sends a cookie on cross-site requests (RFC 6265bis Section 5.4.7).
// This enum describes the attribute stored on the cookie; use SameSiteContextType (policy.goose)
// to describe the incoming request or navigation itself.
//
// In the wild, servers often omit SameSite on legacy cookies (Default), send explicit Lax/Strict/None,
// or occasionally send typos or vendor tokens (Unknown).
enum SameSite {
    // Server omitted the SameSite attribute. Modern browsers treat it like Lax, except during a
    // 2-minute window after creation when unsafe top-level navigations (such as cross-site POST
    // form submissions) are still allowed if there was no cross-site redirect hop.
    Default,
    // Explicit SameSite=Lax. Sent on same-site requests and top-level safe navigations (GET/HEAD)
    // such as clicking a link from another site. Blocked on cross-site subresources (img, fetch,
    // iframe) and cross-site POSTs, with no 2-minute grace window.
    Lax,
    // Explicit SameSite=Strict. Sent only when the request origin shares scheme and eTLD+1 with the
    // page. Dropped even when a user clicks a normal link from an external site, so avoid it for
    // the primary landing-page session unless you expect a re-login flow.
    Strict,
    // Explicit SameSite=None. Sent on cross-site requests including third-party iframes, fetch,
    // and OAuth POST callbacks. validate_security rejects SameSite=None without cookie_val.secure;
    // can_set_for_context separately checks opts.is_secure_channel (not cookie_val.secure).
    None,
    // Server sent an unrecognized SameSite value (for example, "SameSite=Foo"). parse_same_site
    // returns Unknown instead of guessing; is_sendable_for_samesite treats it like Default.
    Unknown,
}

// Canonical string representation of same_site_mode.
fn wing_cookie_internal::same_site_to_string(same_site_mode: cookie::SameSite) -> const u8[:] {
    const for <N, V> in variants<cookie::SameSite> {
        let v: cookie::SameSite = default<V>();
        if same_site_mode == v { return N; }
    }
    return "Unknown";
}

// Parses a SameSite attribute value case-insensitively (RFC 6265bis Section 5.4.7).
// Recognizes "Lax", "Strict", and "None". Returns SameSite.Unknown for empty or unrecognized values
// so callers can distinguish an omitted attribute (Default) from an invalid one (Unknown).
//
// Example:
//   raw_val = "Strict"
//   returns: SameSite.Strict
fn parse_same_site(raw_val: const u8[:]) -> SameSite {
    const for <N, V> in variants<SameSite> {
        let v: SameSite = default<V>();
        if v != SameSite.Unknown && v != SameSite.Default && raw_val.eq_ascii_fold(N) {
            return v;
        }
    }
    return SameSite.Unknown;
}

// Priority sets eviction order when a jar exceeds its per-domain (180) or global (3300) cookie cap.
// This is a non-standard Chromium extension (Set-Cookie: Priority=Low|Medium|High), not part of
// RFC 6265bis. Servers that do not target Chromium omit it, and clients default to Medium.
//
// It does not affect request ordering or sendability; it only decides which cookies survive GC.
enum Priority {
    // Evicted first when a domain exceeds its quota (30 protected slots per domain).
    Low,
    // Default when the server omits Priority. 50 protected slots per domain.
    Medium,
    // Kept longest under memory pressure (70 protected slots per domain).
    High,
    // Server sent an unrecognized Priority value. Ranked like Medium during eviction and omitted
    // when serializing Set-Cookie.
    Unknown,
}

// Canonical string representation of priority_level.
fn wing_cookie_internal::priority_to_string(priority_level: cookie::Priority) -> const u8[:] {
    const for <N, V> in variants<cookie::Priority> {
        let v: cookie::Priority = default<V>();
        if priority_level == v { return N; }
    }
    return "Unknown";
}

// Parses a Priority attribute value case-insensitively ("Low", "Medium", or "High").
// Returns Priority.Unknown for unrecognized values.
//
// Example:
//   raw_val = "high"
//   returns: Priority.High
fn parse_priority(raw_val: const u8[:]) -> Priority {
    const for <N, V> in variants<Priority> {
        let v: Priority = default<V>();
        if v != Priority.Unknown && raw_val.eq_ascii_fold(N) {
            return v;
        }
    }
    return Priority.Unknown;
}

// SourceScheme records which URL scheme originally created the cookie (Chromium Origin-Bound
// Cookies). It is separate from the Secure attribute: a cookie set over https:// without the Secure
// flag still gets SourceScheme.Secure so an http:// response on the same host cannot replace that
// slot in place. This does not stop shadowing: for domain-scoped cookies where the HTTPS cookie
// lacks Secure, a plain http:// Set-Cookie creates a separate entry that can coexist and match
// HTTPS requests.
//
// CanonicalCookieJar allows Secure to upgrade NonSecure, but blocks NonSecure from overwriting
// Secure.
enum SourceScheme {
    // Origin scheme was not recorded (typical for newly constructed structs or legacy imports).
    Unset,
    // Cookie was created over plain http:// (including HTTP loopback cookies without Secure or on
    // non-80 ports such as 8080, so NonSecure does not always mean a non-trustworthy origin).
    NonSecure,
    // Cookie was created over https://, or over HTTP loopback (localhost, 127.0.0.1, ::1) when
    // the cookie has Secure and uses port 80 or an unspecified port (rewritten to port 443).
    Secure,
    // Serialized storage held a scheme code this version does not recognize.
    Unknown,
}

// Canonical string representation of source_scheme.
fn wing_cookie_internal::source_scheme_to_string(source_scheme: cookie::SourceScheme) -> const u8[:] {
    const for <N, V> in variants<cookie::SourceScheme> {
        let v: cookie::SourceScheme = default<V>();
        if source_scheme == v { return N; }
    }
    return "Unknown";
}

// Parses a serialized source scheme string case-insensitively.
//
// Example:
//   raw_val = "secure"
//   returns: cookie::SourceScheme.Secure
fn wing_cookie_internal::parse_source_scheme(raw_val: const u8[:]) -> cookie::SourceScheme {
    const for <N, V> in variants<cookie::SourceScheme> {
        let v: cookie::SourceScheme = default<V>();
        if v != cookie::SourceScheme.Unknown && raw_val.eq_ascii_fold(N) {
            return v;
        }
    }
    return cookie::SourceScheme.Unknown;
}

// DeleteCause names why a cookie was rejected, overwritten, or removed, mirroring Chromium's
// CanonicalCookie deletion notifications.
//
// Current behavior in cookie/parser.goose: parse_canonical_set_cookie and
// parse_canonical_set_cookie_into return CONTROL_CHAR when a header contains prohibited CTL bytes
// and UNKNOWN for all other outcomes (including success). The remaining variants exist for parity
// with Chromium persistence/observer models and callers building deletion logs.
enum DeleteCause {
    // No specific cause recorded (also returned on success by parse_canonical_set_cookie).
    UNKNOWN,
    // Removed because Max-Age or Expires was in the past when checked.
    EXPIRED,
    // Replaced in-place by a new Set-Cookie with the same key (name, domain, path, host_only,
    // partition_key, scheme, and port for host-only cookies).
    OVERWRITE,
    // Deleted directly by caller or user action (for example, clearing site data).
    EXPLICIT,
    // Removed by a deletion path that did not track a more specific reason.
    UNKNOWN_DELETION,
    // Removed internally where observers should not record a user-visible deletion event.
    DONT_RECORD,
    // Dropped because the eTLD+1 exceeded the per-domain cookie limit (default 180).
    EVICTED_DOMAIN,
    // Dropped because the jar exceeded the global cookie limit (default 3300).
    EVICTED_GLOBAL,
    // Existing cookie was removed by a newly received Set-Cookie carrying an already-expired
    // Expires or Max-Age<=0 (the standard HTTP way servers delete cookies).
    EXPIRED_OVERWRITE,
    // Header contained a prohibited ASCII control byte (%x00-08, %x0A-1F, or %x7F).
    CONTROL_CHAR,
    // Rejected because a Secure cookie (or __Secure-/__Host- prefix) arrived over plain http://.
    NON_SECURE,
}
