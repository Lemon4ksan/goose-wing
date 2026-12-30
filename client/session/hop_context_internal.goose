// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal request execution context, URL/query/origin helpers, redirect transitions, and RFC 6265bis cookie bridge.
// ============================================================================
// Hop Context & Cookie Bridge (client/session/hop_context_internal.goose)
// ----------------------------------------------------------------------------
//   init_execution_context -> build_effective_url -> validate_hop_prerequisites
//     -> format_url_origin / format_h2_request_target_path
//     -> compute_hop_{samesite_context,partition_key} -> prepare_hop_cookie_header
//     -> ingest_hop_response_cookies / process_redirect_hop / finalize_success
//
// Usage:
//   let ok = client_internal::format_url_origin(parsed_url, out);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import cookie.constants;
import cookie.canonical;
import cookie.psl;
import cookie.parser;
import cookie.policy;
import cookie.engine;
import fingerprint.profile;
import http.request;
import http.response;
import http.headers;
import http.hsts;
import wire.pipeline;
import client.redirect;
import client.telemetry;
import client.client;
import client.internal;
import client.stream_facade_internal;
import .ssrf;

namespace client = wing_client;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

struct RequestExecutionContext {
    url_chain:          url::Url[..16]           = [],
    current_method:     u8[..16]                 = [],
    headers:            http::HeaderMap          = http::HeaderMap { .. },
    rewindable:         bool                     = true,
    body_consumed:      bool                     = false,
    body_prechunked:    bool                     = false,
    initiator:          url::Origin              = url::Origin { .. },
    has_initiator:      bool                     = false,
    top_frame_origin:   url::Origin              = url::Origin { .. },
    site_for_cookies:   http::SiteForCookies     = http::SiteForCookies { .. },
    first_party_policy: rfc::FirstPartyURLPolicy =
        rfc::FirstPartyURLPolicy.UPDATE_FIRST_PARTY_URL_ON_REDIRECT,
    is_main_frame:           bool                          = true,
    is_reload:               bool                          = false,
    redirect_mode:           client::RedirectMode          = client::RedirectMode.Follow,
    redirect_count:          i64                           = 0,
    max_redirects:           i64                           = 10,
    tainted_origin:          bool                          = false,
    had_cross_site_hop:      bool                          = false,
    cors_mode:               bool                          = false,
    auth_retried:            bool                          = false,
    early_data_disabled:     bool                          = false,
    cache_taint:             client::RedirectHopCacheTaint = client::RedirectHopCacheTaint { .. },
    timings:                 client::RequestTimings        = client::RequestTimings { .. },
    redirect_us:             i64                           = 0,
    deadline_ns:             i64                           = 0,
    current_referrer:        u8[..2048]                    = [],
    current_referrer_policy: client::ReferrerPolicy        = client::ReferrerPolicy.StrictOriginWhenCrossOrigin,
    timeout_ms:              i64                           = 0,
    body:                    u8[>..]                       = [],
}

// Extracts origin string from parsed Url, including scheme prefix for secure schemes.
fn format_url_origin<B>(url_val: const url::Url&, out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    if url_val.is_secure_scheme() {
        guard out.try_append(url_val.scheme()) && out.try_append("://") else { return false; }
    }
    let host = url_val.hostname();
    let port = url_val.effective_port();
    var port_buf: u8[..16] = [];
    port.format_i64_dec(port_buf);
    guard out.try_append(host) && out.try_push(':') && out.try_append(port_buf[..]) else {
        return false;
    }
    committed = true;
    return true;
}

fn target_has_scheme(target: const u8[:]) -> bool {
    guard target.len >= 4 else { return false; }
    return goose_core::find(target, "://") >= 0;
}

fn resolve_target_origin<B>(target: const u8[:], out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    if target_has_scheme(target) {
        let parsed, _ = url::parse(target);
        if parsed.valid {
            guard format_url_origin(parsed, out) else { return false; }
            committed = true;
            return true;
        }
    } else if target.len > 0 {
        guard out.try_append("https://") else { return false; }
    }
    guard out.try_append(target) else { return false; }
    committed = true;
    return true;
}

inline fn format_h2_request_target_path<B>(current_url: const url::Url&, out_path: B&) -> bool {
    let p_str = current_url.pathname();
    if p_str.len > 0 {
        guard out_path.try_append(p_str) else { return false; }
    } else {
        guard out_path.try_push('/') else { return false; }
    }
    let q_str = current_url.search();
    if q_str.len > 0 {
        guard out_path.try_append(q_str) else { return false; }
    }
    return out_path.len <= 1024;
}

inline fn append_single_query_param<B>(
    query_item: const http::QueryItem&,
    sep:        u8,
    out:        B&,
) -> bool {
    guard out.try_push(sep) else { return false; }
    guard url::append_query_component(query_item.key[..], out) else { return false; }
    guard out.try_push('=') else { return false; }
    return url::append_query_component(query_item.value[..], out);
}

// Appends query parameters to a URL buffer, preserving trailing fragment if present (RFC 3986 Section 4.1).
// Rolls back `out` on capacity overflow and returns `false`.
fn append_query_params_preserving_fragment<B>(
    out:          B&,
    query_params: const http::QueryItem[:],
) -> bool {
    guard query_params.len > 0 else { return true; }

    let hash_pos = out[..].index_of_byte('#');
    var has_query_mark = false;
    var hash_buf: u8[..2048] = [];
    if hash_pos >= 0 && hash_pos <= out.len {
        has_query_mark = out[..hash_pos].contains_byte('?');
        guard hash_buf.try_set(out[hash_pos..]) else { return false; }
        out.resize(hash_pos);
    } else {
        has_query_mark = out[..].contains_byte('?');
    }

    // Invariant(query-rollback): Only shrink back to base_len (never grow via resize), then restore hash_buf.
    let base_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(base_len);
        if hash_buf.len > 0 {
            let _ = out.try_append(hash_buf[..]);
        }
    };

    for &query_item, param_idx in query_params {
        let sep: u8 = if param_idx == 0 && !has_query_mark { '?' } else { '&' };
        guard append_single_query_param(query_item, sep, out) else { return false; }
    }

    if hash_buf.len > 0 {
        guard out.try_append(hash_buf[..]) else { return false; }
    }
    committed = true;
    return true;
}

// Builds the effective request URL from base_url, req_url, and query_params.
// Fragments are preserved and appended after query parameters (RFC 3986 Section 4.1).
// Clears `out` and returns `false` if the effective URL or query string exceeds buffer capacity.
fn build_effective_url<B>(
    base_url:     const u8[:],
    req_url:      const u8[:],
    query_params: const http::QueryItem[:],
    out:          B&,
) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    let parsed_base, _ = url::parse(base_url);
    if parsed_base.valid {
        let eff_url = parsed_base.resolve_endpoint(req_url);
        guard eff_url.valid && out.try_append(eff_url.href[..]) else { return false; }
    } else if req_url.starts_with_fold("http://") || req_url.starts_with_fold("https://") {
        guard out.try_append(req_url) else { return false; }
    } else {
        guard out.try_append(base_url) else { return false; }
        if base_url.len > 0 && !goose_core::ends_with(base_url, "/") && !goose_core::starts_with(req_url, "/") {
            guard out.try_push('/') else { return false; }
        }
        guard out.try_append(req_url) else { return false; }
    }

    guard append_query_params_preserving_fragment(out, query_params) else { return false; }
    committed = true;
    return true;
}

fn validate_hop_prerequisites(session: const client::Session&, current_url: const url::Url&) -> http::Error {
    if session.https_only && current_url.scheme() != "https" {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "ssrf_guard", "https_only policy violated");
    }
    let ssrf_err = client::validate_url_against_ssrf(current_url, session.ssrf_guard);
    if ssrf_err != client::RedirectError.None {
        return http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", redirect_error_to_string(ssrf_err));
    }
    return http::Error { .. };
}

fn finalize_success_response(ctx: const RequestExecutionContext&, resp: http::Response&) {
    resp.redirect_count = ctx.redirect_count;
    let _ = resp.final_method.try_set(ctx.current_method[..]);
    resp.url_chain.clear();
    for &hop_u in ctx.url_chain {
        var u_str: u8[..256] = [];
        let h = hop_u.href[..];
        let n = min(h.len, u_str.cap);
        if n > 0 && n <= h.len {
            let _ = u_str.try_set(h[..n]);
        }
        guard resp.url_chain.try_push(u_str) else { break; }
    }
}

fn merge_session_and_request_headers(
    headers:                 http::HeaderMap&,
    default_headers:         const http::HeaderMap&,
    req_headers:             const http::HeaderMap&,
    profile:                 fingerprint::Profile,
    disable_accept_encoding: bool = false,
) {
    http::copy_headers(default_headers, headers);
    for &e in req_headers.entries {
        let name = http::entry_name(req_headers, e);
        http::remove_header_by_name(headers, name);
    }
    http::append_all_headers(req_headers, headers);
    if disable_accept_encoding {
        if http::find_header(req_headers, "accept-encoding").len == 0 {
            http::remove_header_by_name(headers, "Accept-Encoding");
        }
    } else if profile != fingerprint::Profile.None && http::find_header(headers, "accept-encoding").len == 0 {
        http::set_header(headers, "Accept-Encoding", "zstd, br, gzip");
    }
}

// Sanitizes the Hop-0 request `Referer` header and `ctx.current_referrer` according to `ctx.current_referrer_policy`.
//
// Example:
//   ctx.current_referrer = "https://a.example/secret?k=1", parsed_initial = "https://b.example/api"
//   sets ctx.current_referrer = "https://a.example/" and Referer header = "https://a.example/"
fn sanitize_initial_request_referrer(
    session:        const client::Session&,
    ctx:            RequestExecutionContext&,
    parsed_initial: const url::Url&,
) {
    if !session.enable_referer {
        ctx.current_referrer.clear();
        http::remove_header_by_name(ctx.headers, "Referer");
        return;
    }
    let hdr_ref = http::find_header(ctx.headers, "Referer");
    guard hdr_ref.len > 0 || ctx.current_referrer.len > 0 else { return; }
    if hdr_ref.len > 0 && !ctx.current_referrer.try_set(hdr_ref) {
        ctx.current_referrer.clear();
        http::remove_header_by_name(ctx.headers, "Referer");
        return;
    }
    let parsed_ref, _ = url::parse(ctx.current_referrer[..]);
    guard parsed_ref.valid else {
        ctx.current_referrer.clear();
        http::remove_header_by_name(ctx.headers, "Referer");
        return;
    }
    let rel = classify_redirect_origin_relation(parsed_ref, parsed_initial);
    var sanitized_ref: u8[..2048] = [];
    compute_new_referrer(
        parsed_ref,
        parsed_initial,
        ctx.current_referrer_policy,
        RedirectReferrerOptions {
            is_cross_origin: rel.is_cross_origin,
            is_downgrade:    rel.is_downgrade,
        },
        sanitized_ref,
    );
    if sanitized_ref.len > 0 && ctx.current_referrer.try_set(sanitized_ref[..]) {
        http::set_header(ctx.headers, "Referer", sanitized_ref[..]);
    } else {
        ctx.current_referrer.clear();
        http::remove_header_by_name(ctx.headers, "Referer");
    }
}

fn init_execution_context(
    session:        const client::Session&,
    req:            const http::Request&,
    parsed_initial: const url::Url&,
) -> RequestExecutionContext {
    let eff_timeout_ms = if req.timeout > 0 { req.timeout } else { session.timeout_ms };
    let now_ns = goose_core::mul_sat_i64(client::effective_clock_us(session), 1000);
    let eff_deadline_ns = if eff_timeout_ms > 0 {
        goose_core::add_sat_i64(now_ns, goose_core::mul_sat_i64(eff_timeout_ms, 1000000))
    } else {
        0
    };
    let is_rewindable = !req.is_secret_body && req.rewindable;
    var ctx = RequestExecutionContext {
        current_method:          copy(req.method),
        rewindable:              is_rewindable,
        body_consumed:           false,
        body_prechunked:         req.body_prechunked,
        early_data_disabled:     req.disallow_early_data,
        cors_mode:               req.cors_mode,
        tainted_origin:          req.tainted_origin,
        is_main_frame:           req.is_main_frame,
        is_reload:               req.is_reload,
        redirect_mode:           session.redirect_mode,
        redirect_count:          0,
        max_redirects:           session.max_redirects,
        first_party_policy:      req.first_party_policy,
        current_referrer_policy: session.default_referrer_policy,
        timeout_ms:              req.timeout,
        deadline_ns:             eff_deadline_ns,
        ..
    };

    let req_ref = http::header(req, "Referer");
    if req_ref.len > 0 && !ctx.current_referrer.try_set(req_ref) {
        ctx.current_referrer.clear();
    }

    if req.body.len > 0 {
        ctx.body.append(req.body[..]);
    } else if is_rewindable && req.rewind_buf.len > 0 {
        ctx.body.append(req.rewind_buf[..]);
    }

    if req.has_initiator {
        ctx.initiator = copy(req.initiator);
        ctx.has_initiator = true;
    } else {
        ctx.initiator = url::origin(parsed_initial);
        ctx.has_initiator = true;
    }

    if ctx.top_frame_origin.host.len == 0 {
        ctx.top_frame_origin = url::origin(parsed_initial);
    }

    if req.has_site_for_cookies {
        ctx.site_for_cookies = copy(req.site_for_cookies);
    } else {
        ctx.site_for_cookies = cookie::site_for_cookies_from_parsed_url(parsed_initial);
    }

    merge_session_and_request_headers(
        ctx.headers, session.default_headers, req.headers, session.profile, session.disable_accept_encoding,
    );
    sanitize_initial_request_referrer(session, ctx, parsed_initial);
    let _ = ctx.url_chain.try_push(parsed_initial);
    return ctx;
}

struct SameSiteEvalFlags {
    is_first_p:     bool = false,
    init_same_site: bool = false,
    safe_method:    bool = false,
}

// Defense(samesite-cross-site-hop): Evaluates NEVER_CHANGE_FIRST_PARTY_URL and had_cross_site_hop
// before granting SameSiteStrict; removing leaks Strict cookies after cross-site redirect chains.
fn classify_main_frame_samesite(
    ctx:   const RequestExecutionContext&,
    flags: SameSiteEvalFlags,
) -> cookie::SameSiteContextType {
    if ctx.first_party_policy == rfc::FirstPartyURLPolicy.NEVER_CHANGE_FIRST_PARTY_URL && !flags.is_first_p {
        return cookie::SameSiteContextType.CrossSite;
    }
    if ctx.had_cross_site_hop {
        return if flags.safe_method {
            cookie::SameSiteContextType.SameSiteLax
        } else {
            cookie::SameSiteContextType.CrossSite
        };
    }
    if flags.is_first_p && flags.init_same_site {
        return cookie::SameSiteContextType.SameSiteStrict;
    }
    return if flags.safe_method {
        cookie::SameSiteContextType.SameSiteLax
    } else {
        cookie::SameSiteContextType.SameSiteLaxMethodUnsafe
    };
}

fn classify_subframe_samesite(
    ctx:   const RequestExecutionContext&,
    flags: SameSiteEvalFlags,
) -> cookie::SameSiteContextType {
    if ctx.had_cross_site_hop || !flags.is_first_p {
        return cookie::SameSiteContextType.CrossSite;
    }
    if flags.init_same_site {
        return cookie::SameSiteContextType.SameSiteStrict;
    }
    return if flags.safe_method {
        cookie::SameSiteContextType.SameSiteLax
    } else {
        cookie::SameSiteContextType.SameSiteLaxMethodUnsafe
    };
}

// Computes the SameSite cookie context for a request hop.
fn compute_hop_samesite_context(
    ctx:         const RequestExecutionContext&,
    current_url: const url::Url&,
    safe_method: bool,
) -> cookie::SameSiteCookieContext {
    let is_first_p = !ctx.site_for_cookies.is_null &&
        cookie::is_first_party(ctx.site_for_cookies, current_url.href[..], true);
    let init_same_site = !ctx.has_initiator || (
        ctx.initiator.kind != url::OriginKind.Opaque && cookie::is_schemeful_same_site(
            ctx.initiator.scheme[..], ctx.initiator.host[..],
            current_url.scheme(), current_url.hostname(),
        )
    );
    let flags = SameSiteEvalFlags {
        is_first_p:     is_first_p,
        init_same_site: init_same_site,
        safe_method:    safe_method,
    };
    let samesite_ctx_type = if ctx.site_for_cookies.is_null {
        cookie::SameSiteContextType.CrossSite
    } else if ctx.is_main_frame {
        classify_main_frame_samesite(ctx, flags)
    } else {
        classify_subframe_samesite(ctx, flags)
    };
    return cookie::SameSiteCookieContext {
        context_type:       samesite_ctx_type,
        schemefully_same:   ctx.site_for_cookies.schemefully_same,
        is_reload:          ctx.is_reload,
        had_cross_site_hop: ctx.had_cross_site_hop,
    };
}

// Computes the SameSite cookie context for Set-Cookie response ingestion
// (Chromium `net::cookie_util::ComputeSameSiteContextForResponse` / `MakeInclusiveForSet`,
// `cookie_util.cc:992-1047`): main-frame navigations whose target URL is first-party
// relative to `site_for_cookies` can set `SameSite=Lax` and `SameSite=Strict` cookies.
fn compute_hop_samesite_context_for_response(
    ctx:               const RequestExecutionContext&,
    current_url:       const url::Url&,
    req_samesite_eval: const cookie::SameSiteCookieContext&,
) -> cookie::SameSiteCookieContext {
    var resp_ctx = copy(req_samesite_eval);
    if ctx.is_main_frame && !ctx.site_for_cookies.is_null {
        let is_first_p = cookie::is_first_party(ctx.site_for_cookies, current_url.href[..], true);
        if is_first_p && resp_ctx.context_type == cookie::SameSiteContextType.CrossSite {
            resp_ctx.context_type = cookie::SameSiteContextType.SameSiteLax;
        }
    }
    return resp_ctx;
}

fn append_site_partition_key<B>(
    scheme:       const u8[:],
    fallback_sch: const u8[:],
    raw_host:     const u8[:],
    extract_etld: bool,
    out:          B&,
) -> bool {
    let eff_sch = if scheme.len > 0 { scheme } else { fallback_sch };
    guard eff_sch.len > 0 else { return false; }
    var etld: u8[..256] = [];
    if extract_etld {
        cookie::extract_etld_plus_one(raw_host, etld);
    }
    let site_host = if extract_etld && etld.len > 0 { etld[..] } else { raw_host };
    return out.try_append(eff_sch) && out.try_append("://") && out.try_append(site_host);
}

// Derives the top-level site partition key for CHIPS cookies (RFC 6265bis).
//
// Example:
//   ctx.top_frame_origin = "https://example.com"
//   returns: out = "https://example.com"
fn compute_hop_partition_key<B>(
    ctx:         const RequestExecutionContext&,
    current_url: const url::Url&,
    out:         B&,
) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    let fallback_sch = current_url.scheme();
    if ctx.top_frame_origin.host.len > 0 {
        committed = append_site_partition_key(
            ctx.top_frame_origin.scheme[..], fallback_sch, ctx.top_frame_origin.host[..], true, out,
        );
        return;
    }
    if !ctx.site_for_cookies.is_null && ctx.site_for_cookies.registrable_domain.len > 0 {
        committed = append_site_partition_key(
            ctx.site_for_cookies.scheme[..], fallback_sch, ctx.site_for_cookies.registrable_domain[..], false, out,
        );
        return;
    }
    committed = append_site_partition_key(fallback_sch, fallback_sch, current_url.hostname(), true, out);
}

// Matches and attaches Cookie headers from the canonical jar to outbound request headers.
fn prepare_hop_cookie_header(
    session:       client::Session&,
    ctx:           RequestExecutionContext&,
    current_url:   const url::Url&,
    samesite_eval: const cookie::SameSiteCookieContext&,
    safe_method:   bool,
) {
    let is_sec_channel = current_url.is_secure_scheme() ||
        cookie::is_trustworthy_non_crypto_host(current_url.hostname());
    var part_key: u8[..256] = [];
    compute_hop_partition_key(ctx, current_url, part_key);
    let allow_lax = ctx.is_main_frame &&
        samesite_eval.context_type != cookie::SameSiteContextType.CrossSite &&
        samesite_eval.context_type != cookie::SameSiteContextType.SameSiteLaxMethodUnsafe;
    let _ = cookie::encode_cookie_header_to_map(
        session.jar,
        current_url.hostname(),
        current_url.pathname(),
        current_url.scheme(),
        current_url.effective_port(),
        cookie::SourceOptions { is_http_api: true, url_is_secure: is_sec_channel },
        part_key[..],
        client::effective_clock_us(session),
        cookie::AccessOptions {
            is_same_site:            samesite_eval.context_type == cookie::SameSiteContextType.SameSiteStrict,
            is_top_level_navigation: allow_lax,
            is_safe_method:          safe_method,
            had_cross_site_hop:      samesite_eval.had_cross_site_hop,
        },
        ctx.headers,
    );
}

fn ingest_set_cookie_header_entry<Jar>(
    jar:           Jar&,
    current_url:   const url::Url&,
    def_path:      const u8[:],
    samesite_eval: const cookie::SameSiteCookieContext&,
    opts:          cookie::InclusionOptions,
    now_us:        i64,
    part_key:      const u8[:],
    ename:         const u8[:],
    eval:          const u8[:],
) {
    guard ename.eq_ascii_fold("set-cookie") else { return; }
    var parsed_cookie, _, cookie_ok = cookie::parse_canonical_set_cookie(
        eval,
        current_url.hostname(),
        def_path,
        now_us,
    );
    guard cookie_ok else { return; }
    let _, can_write = cookie::can_set_for_context(parsed_cookie, samesite_eval, opts);
    guard can_write else { return; }
    jar.set_cookie_header(current_url.href[..], eval, now_us, part_key);
}

// Ingests Set-Cookie headers from an incoming response hop (stack + OverflowArena) into the canonical jar.
// Defense(cookie-jar-disabled): Enforces session.enable_cookie_jar across all callers including streaming/upload hops.
fn ingest_hop_response_cookies(
    session:       client::Session&,
    ctx:           const RequestExecutionContext&,
    current_url:   const url::Url&,
    samesite_eval: const cookie::SameSiteCookieContext&,
    resp_headers:  const http::HeaderMap&,
    arena:         const http::OverflowArena&,
) {
    guard session.enable_cookie_jar else { return; }
    let resp_samesite = compute_hop_samesite_context_for_response(ctx, current_url, samesite_eval);
    var def_path: u8[..256] = [];
    cookie::compute_default_path(current_url.pathname(), def_path);
    let is_sec_channel = current_url.is_secure_scheme() ||
        cookie::is_trustworthy_non_crypto_host(current_url.hostname());
    let opts = cookie::InclusionOptions {
        is_main_frame:     ctx.is_main_frame,
        is_secure_channel: is_sec_channel,
    };
    var part_key: u8[..256] = [];
    compute_hop_partition_key(ctx, current_url, part_key);

    let now_us = client::effective_clock_us(session);
    for i in http::header_count_spill(resp_headers, arena) {
        let e, ok = http::header_entry_at_spill(resp_headers, arena, i);
        guard ok else { continue; }
        ingest_set_cookie_header_entry(
            session.jar,
            current_url,
            def_path[..],
            resp_samesite,
            opts,
            now_us,
            part_key[..],
            http::entry_name_spill(resp_headers, arena, e),
            http::entry_value_spill(resp_headers, arena, e),
        );
    }
}

fn apply_redirect_transition(
    session:       const client::Session&,
    ctx:           RequestExecutionContext&,
    redirect_info: const client::RedirectInfo&,
) -> http::Error {
    if !redirect_info.clear_body && !ctx.rewindable && (ctx.body_consumed || ctx.body.len > 0) {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "body_rewind", "http: cannot rewind body");
    }
    guard redirect_info.new_method.len <= ctx.current_method.cap &&
        redirect_info.new_referrer.len <= ctx.current_referrer.cap else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "redirect state exceeds capacity");
    }

    ctx.had_cross_site_hop = ctx.had_cross_site_hop || redirect_info.is_cross_site_tainted;
    if ctx.cors_mode && redirect_info.is_cross_origin && ctx.url_chain.len > 0 {
        let prev_idx = ctx.url_chain.len - 1;
        let prev_orig = url::origin(ctx.url_chain[prev_idx]);
        if !ctx.has_initiator || !url::is_same_origin(ctx.initiator, prev_orig) {
            ctx.tainted_origin = true;
        }
    }
    if ctx.is_main_frame && ctx.first_party_policy == rfc::FirstPartyURLPolicy.UPDATE_FIRST_PARTY_URL_ON_REDIRECT {
        ctx.top_frame_origin = url::origin(redirect_info.new_url);
    }
    ctx.site_for_cookies = redirect_info.new_site_for_cookies;
    ctx.auth_retried = false;
    let _ = ctx.current_method.try_set(redirect_info.new_method[..]);
    let _ = ctx.current_referrer.try_set(redirect_info.new_referrer[..]);
    ctx.current_referrer_policy = redirect_info.new_referrer_policy;

    if redirect_info.clear_body {
        core::secure_zeroize_slice(ctx.body[..]);
        ctx.body.clear();
        ctx.rewindable = false;
        ctx.body_consumed = false;
    } else {
        ctx.body_consumed = false;
    }

    let is_trusted = is_trusted_location_host(session, redirect_info.new_url.hostname());
    client::sanitize_headers_on_redirect(
        ctx.headers,
        redirect_info,
        client::RedirectSanitizeOptions {
            cors_mode:                   ctx.cors_mode,
            tainted_origin:              ctx.tainted_origin,
            enable_referer:              session.enable_referer,
            trusted_location_forwarding: is_trusted,
        },
    );
    client::apply_custom_redirect_strip(
        ctx.headers,
        redirect_info.is_cross_origin,
        session.custom_redirect_strip_policy,
    );
    return http::Error { .. };
}

// RFC 9110 Section 15.4: Redirection 3xx - Checks whether response headers (stack + arena) have conflicting Location fields.
fn has_conflicting_location_headers(
    headers: const http::HeaderMap&,
    arena:   const http::OverflowArena&,
    loc_hdr: const u8[:],
) -> bool {
    let expected_loc = loc_hdr.trim_lws();
    for i in http::header_count_spill(headers, arena) {
        let e, ok = http::header_entry_at_spill(headers, arena, i);
        guard ok && http::entry_name_spill(headers, arena, e).eq_ascii_fold("location") else { continue; }
        if http::entry_value_spill(headers, arena, e).trim_lws() != expected_loc {
            return true;
        }
    }
    return false;
}

fn collect_redirect_referrer_policy(
    resp:  const http::Response&,
    arena: const http::OverflowArena&,
    out:   u8[..1024]&,
) {
    guard http::has_header_spill(resp, arena, "Referrer-Policy") else { return; }
    if !http::get_combined_spill(resp.headers, arena, "Referrer-Policy", out, 1024) {
        let _ = out.try_set("no-referrer");
    }
}

fn try_upgrade_hsts_redirect_target(
    session:          const client::Session&,
    current_url:      const url::Url&,
    loc_hdr:          const u8[:],
    upgraded_loc_buf: u8[..2048]&,
) -> bool, bool {
    let hsts_stage_on = wire::is_ingress_stage_enabled(session.wire_pipeline, wire::STAGE_ID_CLI_IN_URL_HSTS);
    guard session.enable_hsts && hsts_stage_on && loc_hdr.len > 0 else { return false, true; }
    let prelim_target, prelim_err = url::parse_with_base(loc_hdr.trim_lws(), current_url);
    guard prelim_err == url::ParseError.None && prelim_target.valid && prelim_target.scheme() == "http" else {
        return false, true;
    }
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    guard http::is_hsts_host(session.hsts, prelim_target.hostname(), now_sec) else {
        return false, true;
    }
    let ok_up = http::hsts_upgrade_url(session.hsts, prelim_target.href[..], now_sec, upgraded_loc_buf);
    return ok_up, ok_up;
}

fn record_redirect_hop_cache_spill(
    taint: client::RedirectHopCacheTaint&,
    resp:  const http::Response&,
    arena: const http::OverflowArena&,
) {
    client::record_redirect_hop_cache_headers(taint, resp.headers);
    guard arena.spill_raw.len > 0 else { return; }
    let cc_spill = http::header_spill(resp, arena, "Cache-Control");
    guard cc_spill.len > 0 else { return; }
    var cc_tok = goose_core::make_byte_tokenizer(cc_spill, ',');
    loop {
        let raw_dir, has_dir = goose_core::token_next(cc_tok);
        guard has_dir else { break; }
        let d_name, _, _ = raw_dir.trim_lws().split_once_byte('=');
        let tok_trim = d_name.trim_lws();
        if tok_trim.eq_ascii_fold("no-store") {
            taint.saw_no_store = true;
        } else if tok_trim.eq_ascii_fold("private") {
            taint.saw_private = true;
        }
    }
}

// Defense(redirect-hsts-multi-loc): Rejects conflicting Location headers and applies HSTS upgrade
// before compute_redirect_info; removing accepts ambiguous redirects or misclassifies HSTS
// targets as downgrades.
fn process_redirect_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    resp:        http::Response&,
    arena:       const http::OverflowArena&,
    current_url: const url::Url&,
    loc_hdr:     const u8[:],
) -> bool, http::Error {
    record_redirect_hop_cache_spill(ctx.cache_taint, resp, arena);
    if ctx.redirect_mode == client::RedirectMode.Manual {
        return false, http::Error { .. };
    }
    if ctx.redirect_mode == client::RedirectMode.Error {
        return false, http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "redirects disabled by mode");
    }
    if ctx.redirect_count >= ctx.max_redirects || ctx.url_chain.len >= ctx.url_chain.cap {
        return false, http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "maximum redirect hops exceeded");
    }
    if has_conflicting_location_headers(resp.headers, arena, loc_hdr) {
        let err_msg = redirect_error_to_string(client::RedirectError.MultipleLocationHeaders);
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "redirect", err_msg);
    }

    // RFC 6797 Section 8.3: URI Loading and Port Mapping - Upgrade http:// redirect target for known HSTS hosts.
    var upgraded_loc_buf: u8[..2048] = [];
    let hsts_upgraded, hsts_ok = try_upgrade_hsts_redirect_target(session, current_url, loc_hdr, upgraded_loc_buf);
    guard hsts_ok else {
        return false, http::make_error(
            rfc::STATUS_BAD_REQUEST, "hsts", "ERR_HSTS_UPGRADE_FAILED: redirect target exceeds HSTS upgrade capacity",
        );
    }
    let eff_loc = if hsts_upgraded { upgraded_loc_buf[..] } else { loc_hdr };

    var combined_ref_policy: u8[..1024] = [];
    collect_redirect_referrer_policy(resp, arena, combined_ref_policy);
    let eval_ctx = client::RedirectEvalCtx {
        url_chain:                       ctx.url_chain[..],
        response_referrer_policy_header: combined_ref_policy[..],
        current_referrer_policy:         ctx.current_referrer_policy,
        current_referrer:                ctx.current_referrer[..],
        current_site_for_cookies:        ctx.site_for_cookies,
        first_party_policy:              ctx.first_party_policy,
        initiator:                       ctx.initiator,
        options: client::RedirectOptions {
            has_initiator:           ctx.has_initiator,
            cors_mode:               ctx.cors_mode,
            tainted_origin:          ctx.tainted_origin,
            is_main_frame:           ctx.is_main_frame,
            had_cross_site_hop:      ctx.had_cross_site_hop,
            post_redirect_keep_mask: session.post_redirect_keep_mask,
        },
        ..
    };
    var redirect_info = client::compute_redirect_info(
        resp.status_code,
        ctx.current_method[..],
        current_url,
        eff_loc,
        eval_ctx,
    );
    redirect_info.insecure_scheme_was_upgraded = hsts_upgraded;

    guard redirect_info.error == client::RedirectError.None else {
        return false, http::make_error(
            rfc::STATUS_BAD_REQUEST, "redirect", redirect_error_to_string(redirect_info.error),
        );
    }

    let redirect_err = apply_redirect_transition(session, ctx, redirect_info);
    guard http::ok(redirect_err) else { return false, redirect_err; }

    let _ = ctx.url_chain.try_push(redirect_info.new_url);
    ctx.redirect_count = goose_core::add_sat_i64(ctx.redirect_count, 1);
    return true, http::Error { .. };
}
