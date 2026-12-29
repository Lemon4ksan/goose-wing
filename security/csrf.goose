// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === W3C Fetch Metadata & Masked CSRF Token Protection ===
//
// Module map:
//   header parse -> parse_sec_fetch_{site,mode,dest} / extract_fetch_context
//   policy eval  -> evaluate_fetch_metadata / evaluate_request_csrf / apply_isolation_headers
//   CSRF tokens  -> mask_csrf_token / generate_masked_csrf_token / verify_masked_csrf_token
//
// Usage:
//   let dec = security::evaluate_request_csrf(guard_cfg, req, "app.example");
//   let ok = security::verify_masked_csrf_token(masked, expected_secret);

// Fetch Metadata resource isolation and cross-origin request protection.
namespace wing_security;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.http;
import .policy_internal;
import .fetch_policy_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security_internal = wing_security_internal;
namespace server = wing_server;

// ---- fetch metadata attribute taxonomy -------------------------------------

// Parsed `Sec-Fetch-Site` request header value (W3C Fetch Metadata).
// Defaults to `Missing` in `FetchContext`. Duplicate `Sec-Fetch-Site` headers collapse to
// `CrossSite` during `extract_fetch_context` and `scan_request_sec_fetch_site`.
enum SecFetchSite {
    // Header was present but empty, unrecognized, or had malformed SF parameters.
    // `evaluate_fetch_metadata` treats `Unknown` via `evaluate_crosssite_fetch` (fail-closed).
    Unknown,
    // `same-origin`: request initiator shares scheme, host, and port with target. Allowed.
    SameOrigin,
    // `same-site`: initiator shares registrable site; gated on `guard_cfg.allow_same_site`,
    // safe methods, user activation, and embedding destination rules.
    SameSite,
    // `cross-site`: initiator is a different site; blocks state mutations and embedding unless
    // the origin is in `guard_cfg.trusted_origins` or the path is exempt.
    CrossSite,
    // `none`: direct user-initiated request (address bar, bookmark). Allowed.
    None,
    // Header was absent from the request; triggers fallback `Origin`/`Referer` checks (a matching
    // `Origin` allows POST with a session cookie). Blocks unsafe requests carrying a session
    // cookie only when both `Origin` and `Referer` are also absent.
    Missing,
}

// Parsed `Sec-Fetch-Mode` request header value (W3C Fetch Metadata).
// Defaults to `Other` in `FetchContext`. Duplicate headers collapse to `Other`.
enum SecFetchMode {
    // `navigate`: top-level or nested document navigation.
    Navigate,
    // `same-origin`: request restricted to the initiator's own origin.
    SameOrigin,
    // `cors`: cross-origin fetch obeying CORS.
    Cors,
    // `no-cors`: opaque cross-origin fetch (e.g., images, scripts, classic form submits).
    NoCors,
    // `websocket`: WebSocket opening handshake request.
    WebSocket,
    // Unrecognized, empty, absent, or duplicated `Sec-Fetch-Mode` value.
    Other,
}

// Parsed `Sec-Fetch-Dest` request header value (W3C Fetch Metadata).
// Defaults to `Other` in `FetchContext`. Duplicate headers collapse to `Other`.
enum SecFetchDest {
    // `document`: top-level document navigation destination.
    Document,
    // `nested-document`: nested document navigation destination.
    NestedDocument,
    // `iframe`: embedding destination (blocked cross-site unless trusted/exempt).
    Iframe,
    // `frame`: legacy frame embedding destination (blocked cross-site unless trusted/exempt).
    Frame,
    // `embed`: plugin `<embed>` destination (blocked cross-site unless trusted/exempt).
    Embed,
    // `object`: plugin `<object>` destination (blocked cross-site unless trusted/exempt).
    Object,
    // `script`: classic/module script destination (blocked cross-site unless trusted/exempt).
    Script,
    // `image`: static asset allowed cross-site when `allow_cross_site_static_assets` is true.
    Image,
    // `style`: static asset allowed cross-site when `allow_cross_site_static_assets` is true.
    Style,
    // `font`: static asset allowed cross-site when `allow_cross_site_static_assets` is true.
    Font,
    // `empty`: `fetch()` / `XMLHttpRequest` / beacon destination.
    Empty,
    // Unrecognized, empty, absent, or duplicated `Sec-Fetch-Dest` value.
    Other,
}

// Specific policy rule that caused `CsrfDecision.RejectForbidden`.
// Format as text with `csrf_reject_reason_to_string`.
enum CsrfRejectReason {
    // Cross-site (or `Unknown` site) request used an unsafe method without a trusted origin.
    CrossSiteStateMutation,
    // Same-site unsafe method rejected because `allow_same_site` is false and origin untrusted.
    DisallowedSameSiteSubdomain,
    // Same-site or cross-site request targeted an embedding destination (`iframe`, `frame`,
    // `embed`, `object`, or `script`).
    CrossSiteFramingOrXssi,
    // Cross-site safe non-navigation request targeted a non-static-asset destination (or static
    // assets are disabled in `CrossOriginGuard`).
    CrossSiteUnauthorizedSubresource,
    // Fallback `Origin`/`Referer` host or scheme did not match `target_host`/`target_scheme` on
    // an unsafe request and the origin is not in `trusted_origins`.
    OriginHostMismatch,
    // Unsafe request carried a `Cookie` header without `Sec-Fetch-Site`, `Origin`, or `Referer`.
    MissingBrowserHeadersWithSessionCookie,
    // Sensitive navigation route lacked `Sec-Fetch-User: ?1` while
    // `require_user_activation_on_sensitive_nav` is true.
    MissingUserActivationOnSensitiveNav,
}

// Authorization verdict returned by `evaluate_fetch_metadata` and `evaluate_request_csrf`.
// Check with `is_allowed(decision)` when you do not need to distinguish exempt routes.
enum CsrfDecision {
    // Request satisfied Fetch Metadata or fallback origin/referer policy.
    Allow,
    // Request violated isolation policy; respond with HTTP 403 and log/inspect `reason`.
    RejectForbidden { reason: CsrfRejectReason },
    // Request path matched `CrossOriginGuard.exempt_paths` on a `/` segment boundary and bypassed
    // Fetch Metadata checks.
    AllowExempt,
}

// Target URI scheme passed to `extract_fetch_context` and `evaluate_request_csrf` for fallback
// `Origin`/`Referer` comparison. Defaults to `Https`.
enum CsrfTargetScheme {
    // Expect `https://` in fallback `Origin`/`Referer` (strips default port `:443`).
    Https,
    // Expect `http://` in fallback `Origin`/`Referer` (strips default port `:80`).
    Http,
}

// 5-attribute vector projection pi_FM(r) = (sigma, mu, delta, u, m)
struct FetchContext {
    method_is_safe:                bool         = true,
    method:                        u8[..16]     = "GET",
    site:                          SecFetchSite = SecFetchSite.Missing,
    mode:                          SecFetchMode = SecFetchMode.Other,
    dest:                          SecFetchDest = SecFetchDest.Other,
    user_activated:                bool         = false,
    has_origin:                    bool         = false,
    origin:                        u8[..256]    = [],
    has_referer:                   bool         = false,
    referer:                       u8[..512]    = [],
    target_scheme:                 u8[..16]     = "https",
    target_host:                   u8[..256]    = [],
    path:                          u8[..512]    = "/",
    has_session_cookie:            bool         = false,
    has_explicit_auth:             bool         = false,
    is_sensitive_navigation_route: bool         = false,
}

struct CrossOriginGuard {
    allow_same_site:                          bool            = false,
    require_user_activation_on_sensitive_nav: bool            = true,
    allow_cross_site_static_assets:           bool            = true,
    trusted_origins:                          u8[..128][..16] = [],
    exempt_paths:                             u8[..128][..16] = [],
}

// Parses Sec-Fetch-Site string value.
//
// Example:
//   val = "same-origin"
//   returns: SecFetchSite.SameOrigin
// Defense(csrf-fetch-metadata): Maps empty Sec-Fetch-Site to Unknown and gates same-site
// GET/iframe access on allow_same_site.
fn parse_sec_fetch_site(val: const u8[:]) -> SecFetchSite {
    let clean = security_internal::strip_sf_parameters(val);
    guard clean.len > 0 else { return SecFetchSite.Unknown; }
    const for <N, V> in variants<SecFetchSite> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: SecFetchSite = v;
            return candidate;
        }
    }
    return SecFetchSite.Unknown;
}

// Parses Sec-Fetch-Mode string value.
//
// Example:
//   val = "navigate"
//   returns: SecFetchMode.Navigate
fn parse_sec_fetch_mode(val: const u8[:]) -> SecFetchMode {
    let clean = security_internal::strip_sf_parameters(val);
    const for <N, V> in variants<SecFetchMode> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: SecFetchMode = v;
            return candidate;
        }
    }
    return SecFetchMode.Other;
}

// Parses Sec-Fetch-Dest string value.
//
// Example:
//   val = "document"
//   returns: SecFetchDest.Document
fn parse_sec_fetch_dest(val: const u8[:]) -> SecFetchDest {
    let clean = security_internal::strip_sf_parameters(val);
    const for <N, V> in variants<SecFetchDest> {
        let v = default<V>();
        let tok = security_internal::wire_token(v);
        if tok.len > 0 && clean == tok {
            let candidate: SecFetchDest = v;
            return candidate;
        }
    }
    return SecFetchDest.Other;
}

fn csrf_reject_reason_to_string(reason: CsrfRejectReason) -> const u8[:] {
    const for <N, V> in variants<CsrfRejectReason> {
        let v: CsrfRejectReason = default<V>();
        if reason == v { return N; }
    }
    return "Unknown";
}

fn is_allowed(decision: const CsrfDecision&) -> bool {
    return match decision {
        Allow => true,
        AllowExempt => true,
        RejectForbidden _ => false,
    };
}

// ---- CrossOriginGuard policy & CSRF tokens ---------------------------------

// Defense(csrf-nonempty-rules): Rejects empty trusted origins and empty or non-'/'-prefixed
// exempt paths so misconfiguration cannot exempt all routes.
fn add_trusted_origin(guard_cfg: CrossOriginGuard&, origin_str: const u8[:]) -> bool {
    let trimmed = origin_str.trim_lws();
    guard trimmed.len > 0 else { return false; }
    var entry: u8[..128] = [];
    guard entry.try_set(trimmed) else { return false; }
    return guard_cfg.trusted_origins.try_push(entry);
}

fn add_exempt_path(guard_cfg: CrossOriginGuard&, path_str: const u8[:]) -> bool {
    let trimmed = path_str.trim_lws();
    guard trimmed.len > 0 && trimmed[0] == '/' else { return false; }
    var entry: u8[..128] = [];
    guard entry.try_set(trimmed) else { return false; }
    return guard_cfg.exempt_paths.try_push(entry);
}

// Branchless constant-time case-insensitive ASCII comparison.
fn subtle_equal_ascii_fold(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    var diff: u32 = 0;
    for i in a.len {
        let ca = goose_core::ascii_to_lower(a[i]);
        let cb = goose_core::ascii_to_lower(b[i]);
        diff |= (ca ^ cb);
    }
    return diff == 0;
}

// Minimum CSRF token entropy floor: 16 bytes (128 bits).
const MIN_CSRF_TOKEN_LEN: i64 = 16;

// Constant-time non-zero scan over a CSRF mask slice.
inline fn is_nonzero_csrf_mask(mask: const u8[:]) -> bool {
    var acc: u8 = 0;
    for b in mask {
        acc |= b;
    }
    return acc != 0;
}

// Constant-time double-submit CSRF token validation (requires >= 16 bytes).
fn validate_csrf_token(cookie_token: const u8[:], request_token: const u8[:]) -> bool {
    guard cookie_token.len >= MIN_CSRF_TOKEN_LEN && request_token.len >= MIN_CSRF_TOKEN_LEN else { return false; }
    return core::ct_eq_bytes(cookie_token, request_token);
}

// Masks a CSRF token using a one-time pad XOR mask into out: [mask (N bytes) | masked_secret (N bytes)].
// Rejects tokens < 16 bytes and all-zero masks (AUTH-21).
// Use `generate_masked_csrf_token` unless supplying an explicit mask (e.g., deterministic tests).
fn mask_csrf_token<B>(mask: const u8[:], raw_secret: const u8[:], out: B&) -> bool {
    guard mask.len >= MIN_CSRF_TOKEN_LEN && mask.len == raw_secret.len else { return false; }
    guard is_nonzero_csrf_mask(mask) else { return false; }
    guard goose_core::mul_sat_i64(mask.len, 2) <= out.cap else { return false; }
    guard out.try_set(mask) else { return false; }
    for i in mask.len { out.push(raw_secret[i] ^ mask[i]); }
    return true;
}

// Generates a fresh CSPRNG one-time pad mask and masks `raw_secret` (>= 16, <= 128 bytes) into `out`.
fn generate_masked_csrf_token<B>(raw_secret: const u8[:], out: B&) -> bool {
    guard raw_secret.len >= MIN_CSRF_TOKEN_LEN && raw_secret.len <= 128 else { return false; }
    var mask: u8[..128] = [];
    mask.resize(raw_secret.len, 0);
    defer core::secure_zeroize_slice(mask[..]);
    let got_rng = if core::sim_rng_is_active() {
        core::sim_rng_fill(mask[..])
    } else {
        core::csprng_fill(mask[..])
    };
    guard got_rng && is_nonzero_csrf_mask(mask[..]) else {
        out.clear();
        return false;
    }
    return mask_csrf_token(mask[..], raw_secret, out);
}

// Unmasks and validates a masked CSRF token against expected raw secret in constant time.
// Rejects tokens < 16 bytes and all-zero masks (AUTH-21).
fn verify_masked_csrf_token(masked_token: const u8[:], expected_unmasked: const u8[:]) -> bool {
    let n = expected_unmasked.len;
    guard n >= MIN_CSRF_TOKEN_LEN && n <= masked_token.len && masked_token.len == goose_core::mul_sat_i64(n, 2) else {
        return false;
    }
    let mask = masked_token[..n];
    let secret = masked_token[n..];
    guard mask.len == n && secret.len == n else { return false; }
    var mask_or: u32 = 0;
    var diff:    u32 = 0;
    for i in n {
        let mask_byte = mask[i];
        mask_or |= mask_byte;
        let unmasked_byte = secret[i] ^ mask_byte;
        diff |= (unmasked_byte ^ expected_unmasked[i]);
    }
    return mask_or != 0 && diff == 0;
}

// Extracts scheme + authority origin prefix from a URL or Origin string (RFC 6454 §4).
// Returns empty slice for opaque ("null") or malformed URLs.
//
// Example:
//   url_or_origin = "https://partner.example.com/checkout?id=1"
//   returns: "https://partner.example.com"
fn extract_origin_from_url(url_or_origin: const u8[:]) -> const u8[:] {
    let s = url_or_origin.trim_lws();
    let scheme_len: i64 = block {
        if s.starts_with_fold("https://") { break 8; }
        if s.starts_with_fold("http://") { break 7; }
        0
    };
    guard scheme_len > 0 && scheme_len <= s.len else { return s[..0]; }
    let rest = s[scheme_len..];
    let delim = goose_core::find_byteset(rest, "/?#");
    let end_idx = if delim >= 0 && delim <= rest.len { delim } else { rest.len };

    let origin_end = goose_core::add_sat_i64(scheme_len, end_idx);
    guard origin_end >= scheme_len && origin_end <= s.len else { return s[..0]; }
    let origin = s[..origin_end];
    guard extract_hostname_from_origin(origin).len > 0 else {
        return s[..0];
    }
    guard scheme_len <= origin.len else { return s[..0]; }
    let norm_host = security_internal::strip_default_origin_port(origin[scheme_len..], scheme_len == 8);
    let norm_end = goose_core::add_sat_i64(scheme_len, norm_host.len);
    guard norm_end >= scheme_len && norm_end <= origin.len else { return s[..0]; }
    return origin[..norm_end];
}

// Extracts host from URL or Origin string (RFC 6454 / RFC 3986).
// Requires valid http:// or https:// scheme prefix; returns empty slice for opaque origins (e.g. "null").
// Default ports (`:443` for https, `:80` for http) are stripped via `extract_origin_from_url`.
//
// Example:
//   url_or_origin = "https://example.com:8080/path"
//   returns: "example.com:8080"
fn extract_host_from_url(url_or_origin: const u8[:]) -> const u8[:] {
    let origin = extract_origin_from_url(url_or_origin);
    guard origin.len >= 7 else { return origin[..0]; }
    if origin.starts_with_fold("https://") && origin.len >= 8 {
        return origin[8..];
    }
    return origin[7..];
}

// Extracts normalized path from relative or absolute URL (RFC 3986 §3.3).
// Strips query parameters and fragments before authority removal to prevent query-slash smuggling.
//
// Example:
//   raw = "https://example.com/api/webhook?foo=bar"
//   returns: "/api/webhook"
fn extract_path_from_url(raw: const u8[:]) -> const u8[:] {
    var s = raw.trim_lws();
    let query_idx = s.index_of_byte('?');
    if query_idx >= 0 && query_idx <= s.len { s = s[..query_idx]; }
    let hash_idx = s.index_of_byte('#');
    if hash_idx >= 0 && hash_idx <= s.len { s = s[..hash_idx]; }

    let prefixes: const u8[:][4] = ["https://", "http://", "wss://", "ws://"];
    for pref in prefixes {
        let rest, ok = s.strip_prefix_fold(pref);
        if ok {
            let slash = rest.index_of_byte('/');
            s = if slash >= 0 && slash <= rest.len { rest[slash..] } else { "/" };
            break;
        }
    }
    while s.len > 1 && s[0] == '/' && s[1] == '/' {
        s = s[1..];
    }
    return if s.len > 0 { s } else { "/" };
}

// Evaluates Fetch Metadata headers against isolation policy.
// Allows same-origin, direct browser navigation, and safe top-level GET/HEAD navigations.
// Rejects cross-site mutative requests (POST, PUT, DELETE, PATCH) unless origin is trusted or exempt.
fn evaluate_fetch_metadata(guard_cfg: const CrossOriginGuard&, ctx: const FetchContext&) -> CsrfDecision {
    if security_internal::is_path_exempt(guard_cfg, ctx.path[..]) {
        return CsrfDecision.AllowExempt;
    }
    if ctx.site == SecFetchSite.None || ctx.site == SecFetchSite.SameOrigin {
        return CsrfDecision.Allow;
    }
    if ctx.site == SecFetchSite.SameSite {
        return security_internal::evaluate_samesite_fetch(guard_cfg, ctx);
    }
    if ctx.site == SecFetchSite.CrossSite || ctx.site == SecFetchSite.Unknown {
        return security_internal::evaluate_crosssite_fetch(guard_cfg, ctx);
    }
    if ctx.has_origin || ctx.has_referer {
        return security_internal::evaluate_fallback_origin_fetch(guard_cfg, ctx);
    }
    if ctx.has_session_cookie && !ctx.method_is_safe {
        return CsrfDecision.RejectForbidden {
            reason: CsrfRejectReason.MissingBrowserHeadersWithSessionCookie,
        };
    }
    return CsrfDecision.Allow;
}

// Extracts FetchContext from an incoming Request.
//
// Example:
//   req.method = "POST", target_host = "api.example.com"
//   returns: ctx with method = "POST", target_host = "api.example.com"
// Defense(csrf-path-canon): Canonicalizes extracted paths through server::canonicalize_route_path
// (clearing ctx.path on failure) to match RadixTree routing.
fn extract_fetch_context<Req>(
    req:              const Req&,
    target_host:      const u8[:]      = "",
    is_sensitive_nav: bool             = false,
    target_scheme:    CsrfTargetScheme = CsrfTargetScheme.Https,
) -> FetchContext {
    var ctx = FetchContext { .. };
    ctx.is_sensitive_navigation_route = is_sensitive_nav;
    let m_len = min(req.method.len, ctx.method.cap);
    if m_len >= 0 && m_len <= req.method.len {
        let _ = ctx.method.try_set(req.method[..m_len]);
    }

    ctx.method_is_safe = security_internal::is_csrf_safe_method(req.method[..]);
    if target_scheme == CsrfTargetScheme.Http {
        let _ = ctx.target_scheme.try_set("http");
    }
    if !ctx.target_host.try_set(target_host) {
        ctx.target_host.clear();
    }

    let req_path = extract_path_from_url(req.url[..]);
    if !server::canonicalize_route_path(req_path, ctx.path) {
        ctx.path.clear();
    }

    var seen = security_internal::SecFetchHeaderSeen { .. };
    for &e in req.headers.entries {
        let name = req.headers.entry_name(e);
        let val = req.headers.entry_value(e).trim_lws();
        if !security_internal::apply_sec_fetch_site_mode(ctx, name, val, seen) &&
            !security_internal::apply_sec_fetch_dest_user(ctx, name, val, seen) {
            security_internal::apply_auth_and_origin_headers(ctx, name, val);
        }
    }

    return ctx;
}

// Evaluates Fetch Metadata CSRF policy directly against an incoming request.
// Fast-paths safe methods (`GET`, `HEAD`, `OPTIONS`, `QUERY`) when `!is_sensitive_nav`,
// `guard_cfg.exempt_paths.len == 0`, and `Sec-Fetch-Site` is `SameOrigin`, `None`, or `Missing`.
fn evaluate_request_csrf<Req>(
    guard_cfg:        const CrossOriginGuard&,
    req:              const Req&,
    target_host:      const u8[:],
    is_sensitive_nav: bool             = false,
    target_scheme:    CsrfTargetScheme = CsrfTargetScheme.Https,
) -> CsrfDecision {
    if !is_sensitive_nav && guard_cfg.exempt_paths.len == 0 &&
        security_internal::is_csrf_safe_method(req.method[..]) {
        let site = security_internal::scan_request_sec_fetch_site(req);
        if site == SecFetchSite.SameOrigin || site == SecFetchSite.None || site == SecFetchSite.Missing {
            return CsrfDecision.Allow;
        }
    }
    let ctx = extract_fetch_context(req, target_host, is_sensitive_nav, target_scheme);
    return evaluate_fetch_metadata(guard_cfg, ctx);
}

inline fn ensure_isolation_vary_header<Res>(res: Res&) {
    if res.headers.inline_slots[security_internal::CSRF_VARY_SLOT as i64] == 0xFF {
        if !security_internal::append_known_isolation_header(
            res.headers,
            rfc::HEADER_VARY,
            rfc::FETCH_METADATA_VARY_VALUE,
            security_internal::CSRF_VARY_SLOT,
            http::HEADER_FLAG_CONTAINS_COMMA,
            rfc::HASH_HDR_VARY,
            true,
        ) {
            res.set_header(rfc::HEADER_VARY, rfc::FETCH_METADATA_VARY_VALUE);
        }
        return;
    }
    let cur_vary = http::get_inline(res.headers, http::WellKnownHeader.Vary);
    guard cur_vary != rfc::FETCH_METADATA_VARY_VALUE else { return; }
    if cur_vary == rfc::HEADER_ORIGIN &&
        res.headers.update_single_vary_value(rfc::FETCH_METADATA_VARY_VALUE) {
        return;
    }
    security_internal::merge_response_vary_tokens(res.headers, rfc::FETCH_METADATA_VARY_VALUE);
}

// Injects Vary and HSTS headers on protected responses to prevent proxy cache desynchronization.
fn apply_isolation_headers<Res>(res: Res&) {
    ensure_isolation_vary_header(res);

    if res.headers.inline_slots[security_internal::CSRF_HSTS_SLOT as i64] == 0xFF {
        if !security_internal::append_known_isolation_header(
            res.headers,
            rfc::HEADER_STRICT_TRANSPORT_SECURITY,
            rfc::HSTS_DEFAULT_VALUE,
            security_internal::CSRF_HSTS_SLOT,
            http::HEADER_FLAG_SECURITY_STATE,
            rfc::HASH_HDR_STRICT_TRANSPORT_SECURITY,
            false,
        ) {
            res.set_header(rfc::HEADER_STRICT_TRANSPORT_SECURITY, rfc::HSTS_DEFAULT_VALUE);
        }
    }
}
