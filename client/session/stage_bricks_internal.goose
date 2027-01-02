// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal L7 client stage evaluation bricks (cache, cookies, CORS/CORP, signatures, Alt-Svc, decompress, auth).
// ============================================================================
// L7 Client Stage Bricks (client/session/stage_bricks_internal.goose)
// ----------------------------------------------------------------------------
//   Ingress: stage_cache_lookup / stage_cookie_load / stage_client_ssrf_guard
//     -> stage_client_dict_negotiate / stage_client_auth_header
//   Egress: stage_client_cookie_store / stage_client_alt_svc / CORS+CORP+Sig
//     -> run_client_decompress_and_limit_stage -> auth_challenge / redirect / cache
//
// Usage:
//   let ok = client_internal::prepare_unframed_h2_h3_request(req, out_headers, out_body);
// ============================================================================
namespace wing_client_internal;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import cookie.constants;
import cookie.canonical;
import cookie.psl;
import cookie.parser;
import cookie.policy;
import cookie.engine;
import http.request;
import http.response;
import http.headers;
import http.headers.chunked;
import http.cache.validators;
import http.cache.engine;
import http.altsvc;
import http.compression_dict;
import http.digest_fields;
import http.early_hints;
import http.hsts;
import http.signatures;
import security.cors;
import security.cross_origin_isolation;
import wire.pipeline;
import client.redirect;
import client.interceptor;
import client.client;
import .ssrf;
import .hop_context_internal;
import .hop_auth_internal;

namespace client = wing_client;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace wire = wing_wire;

fn apply_cache_revalidation_headers(cond_map: const http::HeaderMap&, headers: http::HeaderMap&) {
    for &c_entry in cond_map.entries {
        let c_name = http::entry_name(cond_map, c_entry);
        let c_val = http::entry_value(cond_map, c_entry);
        if !http::has_header(headers, c_name) {
            http::set_header(headers, c_name, c_val);
        }
    }
}

// Performs RFC 9111 HTTP cache lookup and conditional header injection via UFCS on `cache: Cache&`.
// Returns `(StageVerdict.ShortCircuit, -1)` on fresh cache hit, `(StageVerdict.Abort, -1)` on
// `only-if-cached` miss, or `(StageVerdict.Continue, reval_idx)`.
// Defense(cache-vary-hop-headers): Evaluates Vary against effective hop headers (including jar
// cookies) and rebuilds presence_mask on hits/304; removing serves cross-user Vary: Cookie hits.
fn stage_cache_lookup<Cache>(
    req:             const http::Request&,
    eff_url:         const u8[:],
    now_sec:         i64,
    headers:         http::HeaderMap&,
    out_resp:        http::Response&,
    cache:           Cache&,
    enable_cache:    bool,
    method_override: const u8[:] = "",
) -> wire::StageVerdict, i64 {
    guard enable_cache else { return wire::StageVerdict.Continue, -1; }
    var lookup_req = copy(req);
    let _ = lookup_req.url.try_set(eff_url);
    if method_override.len > 0 {
        let _ = lookup_req.method.try_set(method_override);
    }
    lookup_req.headers = copy(headers);
    let lookup_dec = cache.lookup(lookup_req, now_sec);
    if lookup_dec.kind == http::LookupResultKind.Hit {
        out_resp = copy(lookup_dec.cached_response);
        for &e in out_resp.headers.entries {
            http::update_response_presence(out_resp, http::entry_name(out_resp.headers, e));
        }
        http::copy_headers(headers, out_resp.sent_headers);
        return wire::StageVerdict.ShortCircuit { status_code: out_resp.status_code as u16 }, -1;
    }
    if lookup_dec.kind == http::LookupResultKind.Fail504 {
        out_resp = http::Response {
            status_code: rfc::STATUS_GATEWAY_TIMEOUT,
            ..
        };
        let _ = out_resp.effective_url.try_set(eff_url);
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_GATEWAY_TIMEOUT }, -1;
    }
    var reval_idx: i64 = -1;
    if lookup_dec.kind == http::LookupResultKind.Revalidate {
        reval_idx = lookup_dec.entry_idx;
        if reval_idx >= 0 && reval_idx < cache.entries.len {
            let cond_map = cache.entries[reval_idx].build_revalidation_headers();
            apply_cache_revalidation_headers(cond_map, headers);
        }
    }
    return wire::StageVerdict.Continue, reval_idx;
}

// Loads matching cookies from `jar: Jar&` into `headers` via UFCS `jar.encode_cookie_header_to_map(...)`.
fn stage_cookie_load<Jar>(
    headers:       http::HeaderMap&,
    current_url:   const url::Url&,
    samesite_eval: const cookie::SameSiteCookieContext&,
    is_main_frame: bool,
    part_key:      const u8[:],
    safe_method:   bool,
    now_us:        i64,
    jar:           Jar&,
    enable_jar:    bool,
) -> wire::StageVerdict {
    guard enable_jar else { return wire::StageVerdict.Continue; }
    let is_sec_channel = current_url.is_secure_scheme() ||
        cookie::is_trustworthy_non_crypto_host(current_url.hostname());
    let is_top_nav = is_main_frame && samesite_eval.context_type != cookie::SameSiteContextType.CrossSite;
    let _ = jar.encode_cookie_header_to_map(
        current_url.hostname(),
        current_url.pathname(),
        current_url.scheme(),
        current_url.effective_port(),
        cookie::SourceOptions { is_http_api: true, url_is_secure: is_sec_channel },
        part_key,
        now_us,
        cookie::AccessOptions {
            is_same_site:            samesite_eval.context_type == cookie::SameSiteContextType.SameSiteStrict,
            is_top_level_navigation: is_top_nav,
            is_safe_method:          safe_method,
            had_cross_site_hop:      samesite_eval.had_cross_site_hop,
        },
        headers,
    );
    return wire::StageVerdict.Continue;
}

// Updates RFC 9111 HTTP cache and handles 304 Not Modified freshening via UFCS `cache.on_response(...)`.
// Skips storing responses with OverflowArena headers because HttpCache retains stack HeaderMap only.
fn stage_cache_store<Cache>(
    req:            const http::Request&,
    headers:        const http::HeaderMap&,
    effective_url:  const u8[:],
    method:         const u8[:],
    out_resp:       http::Response&,
    cache_ts:       http::CacheTimestamps&,
    revalidate_idx: i64,
    cache:          Cache&,
    enable_cache:   bool,
    arena:          const http::OverflowArena&,
    cache_taint:    client::RedirectHopCacheTaint = client::RedirectHopCacheTaint { .. },
) -> wire::StageVerdict {
    guard enable_cache && arena.spill_raw.len == 0 else {
        return wire::StageVerdict.Continue;
    }
    guard !cache_taint.saw_no_store && !(cache.options.shared && cache_taint.saw_private) else {
        return wire::StageVerdict.Continue;
    }
    cache_ts.response_sec = cache_ts.now_sec;
    var hop_req = copy(req);
    let _ = hop_req.url.try_set(effective_url);
    let _ = hop_req.method.try_set(method);
    hop_req.headers = copy(headers);
    let resp_dec = cache.on_response(hop_req, out_resp, cache_ts, revalidate_idx);
    if resp_dec.kind == http::ResponseDecisionKind.FreshenAndReturn {
        out_resp = copy(resp_dec.response);
        for &e in out_resp.headers.entries {
            http::update_response_presence(out_resp, http::entry_name(out_resp.headers, e));
        }
    }
    return wire::StageVerdict.Continue;
}

fn check_client_cors_response(
    ctx:           const RequestExecutionContext&,
    resp:          const http::Response&,
    arena:         const http::OverflowArena&,
    init_orig_str: const u8[:],
    is_tainted:    bool,
) -> http::Error {
    guard ctx.cors_mode else { return http::Error { .. }; }
    let raw_orig = http::find_header(ctx.headers, "Origin");
    let req_orig = if raw_orig.len > 0 {
        raw_orig
    } else if is_tainted {
        "null"
    } else {
        init_orig_str
    };
    guard req_orig.len > 0 else {
        return http::make_error(rfc::STATUS_FORBIDDEN, "cors", "ERR_FAILED: missing CORS initiator origin");
    }
    let include_creds = http::find_header(ctx.headers, "Cookie").len > 0 ||
        http::find_header(ctx.headers, "Authorization").len > 0;
    let cors_opts = security::ClientCorsVerifyOptions {
        tainted_origin:      is_tainted,
        include_credentials: include_creds,
    };
    if !security::verify_client_cors_response_spill(resp.headers, arena, req_orig, cors_opts) {
        return http::make_error(rfc::STATUS_FORBIDDEN, "cors", "ERR_FAILED: CORS response check failed");
    }
    return http::Error { .. };
}

fn check_client_corp_response(
    resp:            const http::Response&,
    arena:           const http::OverflowArena&,
    init_orig_str:   const u8[:],
    target_orig_str: const u8[:],
) -> http::Error {
    guard http::has_header_spill(resp, arena, "Cross-Origin-Resource-Policy") else {
        return http::Error { .. };
    }
    var corp_buf: u8[..256] = [];
    guard http::get_combined_spill(resp.headers, arena, "Cross-Origin-Resource-Policy", corp_buf, 256) else {
        return http::make_error(rfc::STATUS_FORBIDDEN, "corp", "ERR_BLOCKED_BY_RESPONSE: CORP violation");
    }
    var iso_ctx = security::CrossOriginIsolationContext { .. };
    guard iso_ctx.document_origin.try_set(init_orig_str) else {
        return http::make_error(rfc::STATUS_FORBIDDEN, "corp", "ERR_BLOCKED_BY_RESPONSE: CORP violation");
    }
    if !security::is_subresource_allowed(iso_ctx, target_orig_str, corp_buf[..]) {
        return http::make_error(rfc::STATUS_FORBIDDEN, "corp", "ERR_BLOCKED_BY_RESPONSE: CORP violation");
    }
    return http::Error { .. };
}

// Validates client-side CORS (`Access-Control-Allow-Origin`) and CORP (`Cross-Origin-Resource-Policy`)
// across both stack headers and OverflowArena on cross-origin responses.
fn validate_cors_and_corp_response(
    ctx:         const RequestExecutionContext&,
    current_url: const url::Url&,
    resp:        const http::Response&,
    arena:       const http::OverflowArena&,
) -> http::Error {
    guard ctx.has_initiator else { return http::Error { .. }; }
    let is_opaque = ctx.initiator.kind == url::OriginKind.Opaque;
    let is_tainted = ctx.tainted_origin || is_opaque;
    let target_orig = url::origin(current_url);
    var init_orig_str:   u8[..320] = [];
    var target_orig_str: u8[..320] = [];
    url::serialize_origin(ctx.initiator, init_orig_str);
    url::serialize_origin(target_orig, target_orig_str);
    guard !init_orig_str[..].eq_ascii_fold(target_orig_str[..]) || is_tainted else {
        return http::Error { .. };
    }

    let corp_err = check_client_corp_response(resp, arena, init_orig_str[..], target_orig_str[..]);
    if !http::ok(corp_err) {
        return corp_err;
    }
    return check_client_cors_response(ctx, resp, arena, init_orig_str[..], is_tainted);
}

fn verify_response_signature(
    session:     const client::Client&,
    req:         const http::Request&,
    current_url: const url::Url&,
    method:      const u8[:],
    headers:     const http::HeaderMap&,
    resp:        const http::Response&,
) -> bool {
    guard !session.has_invalid_sig_config else { return false; }
    guard session.sig_public_key.len == 0 || session.sig_public_key.len == 32 else { return false; }
    guard session.sig_public_key.len == 32 else { return true; }
    let has_sig = http::has_header(resp, rfc::HEADER_SIGNATURE) && http::has_header(resp, rfc::HEADER_SIGNATURE_INPUT);
    guard has_sig else { return false; }
    var hop_req = copy(req);
    let _ = hop_req.method.try_set(method);
    let _ = hop_req.url.try_set(current_url.href[..]);
    hop_req.headers = copy(headers);
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    return http::verify_response_ed25519(resp, hop_req, session.sig_key_id[..], session.sig_public_key[..], now_sec);
}

fn stage_client_ssrf_guard(
    current_url: const url::Url&,
    https_only:  bool,
    policy:      const url::SsrfPolicy&,
) -> wire::StageVerdict {
    if https_only && current_url.scheme() != "https" {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_REQUEST };
    }
    let ssrf_err = client::validate_url_against_ssrf(current_url, policy);
    if ssrf_err != client::RedirectError.None {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_FORBIDDEN };
    }
    return wire::StageVerdict.Continue;
}

// Defense(dict-stage-order): Emits or clears Dictionary-ID per active cache entry so delta
// updates do not desync from body decompression (RFC 9842 Section 2.1).
fn stage_client_dict_negotiate(
    headers:     http::HeaderMap&,
    dict_cache:  http::DictionaryCache&,
    enable_dict: bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    is_https:    bool,
    now_sec:     i64,
) -> wire::StageVerdict {
    http::remove_header_by_name(headers, "Available-Dictionary");
    http::remove_header_by_name(headers, "Dictionary-ID");
    guard enable_dict && is_https else { return wire::StageVerdict.Continue; }
    let best_idx = http::find_best_matching_dict_idx(dict_cache, origin_buf, curr_path, now_sec);
    if best_idx >= 0 && best_idx < dict_cache.entries.len {
        let entry .= dict_cache.entries[best_idx];
        append_available_dict_header(headers, entry.sha256_base64[..]);
        if entry.id.len > 0 {
            var id_hdr: u8[..128] = [];
            http::format_dictionary_id_header(id_hdr, entry.id[..]);
            http::set_header(headers, "Dictionary-ID", id_hdr[..]);
        }
    }
    return wire::StageVerdict.Continue;
}

fn stage_client_auth_header(
    pipeline:                client::InterceptorPipeline&,
    headers:                 http::HeaderMap&,
    href:                    const u8[:],
    method:                  const u8[:],
    body_len:                i64,
    redirect_count:          i64,
    allow_sensitive_headers: bool = true,
) -> wire::StageVerdict {
    client::apply_network_interceptors_request(
        pipeline, headers, href, method, body_len, redirect_count, allow_sensitive_headers,
    );
    return wire::StageVerdict.Continue;
}

fn stage_client_cookie_store<Jar>(
    resp_headers:  const http::HeaderMap&,
    current_url:   const url::Url&,
    samesite_eval: const cookie::SameSiteCookieContext&,
    is_main_frame: bool,
    part_key:      const u8[:],
    now_us:        i64,
    jar:           Jar&,
    enable_jar:    bool,
    arena:         const http::OverflowArena&,
) -> wire::StageVerdict {
    guard enable_jar else { return wire::StageVerdict.Continue; }
    var def_path: u8[..256] = [];
    cookie::compute_default_path(current_url.pathname(), def_path);
    let is_sec_channel = current_url.is_secure_scheme() ||
        cookie::is_trustworthy_non_crypto_host(current_url.hostname());
    let opts = cookie::InclusionOptions {
        is_main_frame:     is_main_frame,
        is_secure_channel: is_sec_channel,
    };
    for &e in resp_headers.entries {
        ingest_set_cookie_header_entry(
            jar,
            current_url,
            def_path[..],
            samesite_eval,
            opts,
            now_us,
            part_key,
            http::entry_name_spill(resp_headers, arena, e),
            http::entry_value_spill(resp_headers, arena, e),
        );
    }
    for &e in arena.spill_entries {
        ingest_set_cookie_header_entry(
            jar,
            current_url,
            def_path[..],
            samesite_eval,
            opts,
            now_us,
            part_key,
            http::entry_name_spill(resp_headers, arena, e),
            http::entry_value_spill(resp_headers, arena, e),
        );
    }
    return wire::StageVerdict.Continue;
}

struct AltSvcStageCtx {
    origin_buf:      const u8[:] = "",
    curr_path:       const u8[:] = "",
    now_sec:         i64         = 0,
    max_dict_bytes:  i64         = 0,
    is_https:        bool        = false,
    enable_altsvc:   bool        = false,
    enable_hsts:     bool        = false,
    enable_dict:     bool        = false,
    auto_decompress: bool        = false,
}

fn stage_client_alt_svc(
    resp:        http::Response&,
    current_url: const url::Url&,
    ctx:         const AltSvcStageCtx&,
    altsvc:      http::AltSvcCache&,
    hsts:        http::HstsCache&,
    dict_cache:  http::DictionaryCache&,
    arena:       const http::OverflowArena&,
) -> wire::StageVerdict {
    let link_val = http::header_spill(resp, arena, "Link");
    if link_val.len > 0 {
        let early_hints_status: u16 = 103;
        let eh, ok_eh = http::parse_early_hints(early_hints_status, link_val);
        if ok_eh {
            resp.early_hints = eh;
        }
    }
    if ctx.enable_altsvc {
        if resp.status_code == rfc::STATUS_MISDIRECTED_REQUEST {
            http::update(altsvc, ctx.origin_buf, "clear", ctx.now_sec);
        } else if ctx.is_https {
            let alt_svc_val = http::header_spill(resp, arena, "Alt-Svc");
            if alt_svc_val.len > 0 {
                http::update(altsvc, ctx.origin_buf, alt_svc_val, ctx.now_sec);
            }
        }
    }
    if ctx.enable_hsts && ctx.is_https {
        let hsts_val = http::header_spill(resp, arena, "Strict-Transport-Security");
        if hsts_val.len > 0 {
            http::hsts_cache_update(hsts, current_url.hostname(), hsts_val, ctx.now_sec);
        }
    }
    if ctx.enable_dict && ctx.is_https && http::header_spill(resp, arena, "Use-As-Dictionary").len > 0 {
        var mut_resp = copy(resp);
        ingest_compression_dict_header(
            dict_cache,
            ctx.origin_buf,
            ctx.curr_path,
            ctx.now_sec,
            mut_resp,
            arena,
            ctx.max_dict_bytes,
            ctx.auto_decompress,
        );
    }
    return wire::StageVerdict.Continue;
}

fn stage_client_decompress(
    resp:                   http::Response&,
    dict_cache:             const http::DictionaryCache&,
    strict_mode:            bool,
    now_sec:                i64,
    max_decompressed_bytes: i64,
    arena:                  http::OverflowArena&,
) -> wire::StageVerdict {
    let has_cd = http::has_header_spill(resp, arena, rfc::HEADER_CONTENT_DIGEST);
    if strict_mode && has_cd && !http::verify_response_content_digest_spill(resp, arena) {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_GATEWAY };
    }
    // RFC 9530 Sections 2-3: both Content-Digest and Repr-Digest cover the encoded
    // representation bytes, so Repr-Digest must be checked before content decoding.
    let has_repr_digest = http::has_header_spill(resp, arena, rfc::HEADER_REPR_DIGEST);
    if strict_mode && has_repr_digest && !http::verify_response_repr_digest_spill(resp, arena) {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_GATEWAY };
    }

    let enc = http::header_spill(resp, arena, "Content-Encoding");
    if enc.len > 0 {
        let ok_magic = verify_dict_encoding_precheck(resp.body[..], enc, dict_cache, resp.effective_url[..], now_sec);
        var ok_dec = false;
        var limit_hit = false;
        if ok_magic {
            ok_dec, limit_hit = http::decode_body_with_dictionary_checked_spill(
                resp, arena, dict_cache, now_sec, max_decompressed_bytes,
            );
        }
        if limit_hit {
            resp.body.clear();
            return wire::StageVerdict.Abort { err_code: rfc::STATUS_CONTENT_TOO_LARGE };
        }
        if !ok_dec && strict_mode {
            return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_GATEWAY };
        }
    }

    return wire::StageVerdict.Continue;
}

fn stage_client_auth_challenge(
    session:       client::Client&,
    ctx:           RequestExecutionContext&,
    current_url:   const url::Url&,
    samesite_eval: const cookie::SameSiteCookieContext&,
    safe_method:   bool,
    resp:          http::Response&,
    arena:         const http::OverflowArena&,
) -> wire::StageVerdict {
    guard ctx.body.len == 0 || ctx.rewindable else {
        return wire::StageVerdict.Continue;
    }
    if try_handle_early_data_or_dpop_challenge(session, ctx, current_url, samesite_eval, safe_method, resp, arena) {
        return wire::StageVerdict.RetryAuth;
    }
    let has_auth_source = session.creds.has_credentials || session.private_token_cache.entries.len > 0;
    guard has_auth_source && resp.status_code == rfc::STATUS_UNAUTHORIZED else {
        return wire::StageVerdict.Continue;
    }
    var auth_header_val: u8[..4096] = [];
    defer core::secure_zeroize_slice(auth_header_val[..]);
    guard find_auth_header_from_response(session, ctx, current_url, resp, arena, auth_header_val) else {
        return wire::StageVerdict.Continue;
    }
    prepare_auth_retry_hop(session, ctx, current_url, samesite_eval, safe_method, resp, arena, auth_header_val[..]);
    return wire::StageVerdict.RetryAuth;
}

fn stage_client_redirect(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    resp:        http::Response&,
    current_url: const url::Url&,
    out_err:     http::Error&,
    arena:       const http::OverflowArena&,
) -> wire::StageVerdict {
    let cors_err = validate_cors_and_corp_response(ctx, current_url, resp, arena);
    if !http::ok(cors_err) {
        out_err = cors_err;
        return wire::StageVerdict.Abort { err_code: cors_err.code };
    }
    let loc_hdr = http::header_spill(resp, arena, "Location");
    if !http::is_redirect(resp) {
        finalize_success_response(ctx, resp);
        return wire::StageVerdict.Continue;
    }
    session.pipeline.metrics.redirect_hops += 1;
    let should_continue, red_err = process_redirect_hop(session, ctx, resp, arena, current_url, loc_hdr);
    if !http::ok(red_err) {
        out_err = red_err;
        return wire::StageVerdict.Abort { err_code: red_err.code };
    }
    if should_continue {
        return wire::StageVerdict.FollowRedirect;
    }
    return wire::StageVerdict.Continue;
}

fn verify_raw_response_digests(resp: const http::Response&, arena: const http::OverflowArena&) -> bool {
    if http::has_header_spill(resp, arena, rfc::HEADER_CONTENT_DIGEST) &&
        !http::verify_response_content_digest_spill(resp, arena) {
        return false;
    }
    if http::has_header_spill(resp, arena, rfc::HEADER_REPR_DIGEST) &&
        !http::verify_response_repr_digest_spill(resp, arena) {
        return false;
    }
    return true;
}

fn check_response_body_size_limit(
    session: const client::Session&,
    resp:    http::Response&,
    out_err: http::Error&,
) -> bool {
    guard session.max_response_body_bytes > 0 && resp.body.len > session.max_response_body_bytes else {
        return true;
    }
    resp.body.clear();
    out_err = http::make_error(
        rfc::STATUS_CONTENT_TOO_LARGE,
        "protocol",
        "ERR_RESPONSE_BODY_TOO_LARGE: response body exceeds max_response_body_bytes",
    );
    return false;
}

fn run_client_decompress_and_limit_stage(
    session:     const client::Client&,
    req:         const http::Request&,
    current_url: const url::Url&,
    ctx:         const RequestExecutionContext&,
    out_resp:    http::Response&,
    out_err:     http::Error&,
    arena:       http::OverflowArena&,
) -> wire::StageVerdict {
    guard check_response_body_size_limit(session, out_resp, out_err) else {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_CONTENT_TOO_LARGE };
    }
    let strict_dec = session.strict_content_decoding || session.verify_content_digest;
    if !session.auto_decompress {
        guard !strict_dec || verify_raw_response_digests(out_resp, arena) else {
            out_err = http::make_error(
                rfc::STATUS_BAD_GATEWAY,
                "protocol",
                "ERR_CONTENT_DECODING_FAILED: response digest verification failed",
            );
            return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_GATEWAY };
        }
        return wire::StageVerdict.Continue;
    }
    let max_decomp = if session.max_response_body_bytes > 0 { session.max_response_body_bytes } else { 16777216 };
    let dec_v = stage_client_decompress(
        out_resp,
        session.dict_cache,
        strict_dec,
        div_euclid(client::effective_clock_us(session), 1000000),
        max_decomp,
        arena,
    );
    let dec_abort_code = match dec_v { Abort ab => ab.err_code, _ => 0 };
    if dec_abort_code != 0 {
        if dec_abort_code == rfc::STATUS_CONTENT_TOO_LARGE {
            out_resp.body.clear();
            out_err = http::make_error(
                rfc::STATUS_CONTENT_TOO_LARGE,
                "protocol",
                "ERR_RESPONSE_BODY_TOO_LARGE: response body exceeds max_response_body_bytes",
            );
        } else {
            let dec_msg = "ERR_CONTENT_DECODING_FAILED: content-encoding decompression failed";
            out_err = http::make_error(dec_abort_code, "protocol", dec_msg);
        }
        return dec_v;
    }
    guard check_response_body_size_limit(session, out_resp, out_err) else {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_CONTENT_TOO_LARGE };
    }
    return dec_v;
}

// Applies `run_client_decompress_and_limit_stage` to a buffered live stream response.
//
// Example:
//   out_resp = { headers: "Content-Encoding: gzip", body: <gz> }
//   returns: true, out_resp.body = <plain>
fn decode_stream_egress_body(
    session:  client::Session&,
    req:      const http::Request&,
    out_resp: http::Response&,
    out_err:  http::Error&,
) -> bool {
    var arena = http::OverflowArena { .. };
    let cur_url, _ = url::parse(out_resp.effective_url[..]);
    let ctx = RequestExecutionContext { .. };
    let v = run_client_decompress_and_limit_stage(session, req, cur_url, ctx, out_resp, out_err, arena);
    return match v { Abort _ => false, _ => true };
}

// Strips hop-by-hop `Transfer-Encoding` and decodes H1 chunked payloads + trailers for H2/H3 hops.
fn prepare_unframed_h2_h3_request(
    headers:         const http::HeaderMap&,
    body:            const u8[:],
    body_prechunked: bool,
    out_hdrs:        http::HeaderMap&,
    out_body:        u8[>..]&,
    out_trailers:    http::HeaderMap&,
) -> bool {
    out_body.clear();
    out_trailers.clear();
    http::copy_headers(headers, out_hdrs);
    // RFC 9113 Section 8.2.2 / RFC 9114 Section 4.2: Transfer-Encoding MUST NOT appear in H2/H3.
    http::remove_header_by_name(out_hdrs, "transfer-encoding");
    guard body_prechunked && body.len > 0 else {
        out_body.append(body);
        return true;
    }
    let d_err, consumed = http::decode_chunked_body_with_trailers(body, out_body, out_trailers);
    guard d_err == http::ChunkedDecodeError.None && consumed == body.len else {
        out_body.clear();
        out_trailers.clear();
        return false;
    }
    return true;
}
