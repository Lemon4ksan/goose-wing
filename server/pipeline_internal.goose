// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal server pipeline ingress/egress dispatch and route handler orchestration.
// ============================================================================
// Internal Pipeline Dispatch & Orchestration (server/pipeline_internal.goose)
// ----------------------------------------------------------------------------
//   resolve_pipeline_route_match -> dispatch_ingress_pipeline
//     -> finalize_post_auth_and_egress -> complete_pipeline_egress_and_hooks
//     -> handle_head_method_suppression / maybe_store_server_route_cache
//
// Usage:
//   let pso = server_internal::resolve_route_effective_pso(match_res, caps);
//   server_internal::handle_head_method_suppression(req.method[..], res);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import http.headers;
import http.request;
import http.response;
import http.cache.cache_control;
import http.negotiate;
import http.digest_fields;
import http.server_timing;
import http.problem;
import http.compression_dict;
import security.gcra;
import security.csrf;
import security.cors;
import security.crypto_jar;
import auth.jwt;
import auth.jwks;
import auth.dpop;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .edge_filter;
import .cache;
import .prof_hooks;
import .pipeline;
import .pipeline_ingress_internal;
import .pipeline_egress_internal;

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace server_prof = wing_server_prof;
namespace wire = wing_wire;

inline fn csrf_target_scheme(tls_enabled: bool) -> security::CsrfTargetScheme {
    return if tls_enabled { security::CsrfTargetScheme.Https } else { security::CsrfTargetScheme.Http };
}

inline fn set_pipeline_error_status(
    cfg:    const server::ServerPipelineConfig&,
    res:    http::Response&,
    code:   i32,
    title:  const u8[:],
    detail: const u8[:],
) {
    if cfg.emit_problem_details {
        http::respond_problem(res, code, title, detail);
    } else {
        res.status_code = code;
    }
}

inline fn cors_short_circuit_outcome(status_code: u16) -> server::PipelineOutcome {
    return if status_code == 403 {
        server::PipelineOutcome.CsrfRejected
    } else {
        server::PipelineOutcome.CorsPreflight
    };
}

// Evaluates CORS policies and Sec-Fetch-* cross-origin isolation metadata.
// Returns (outcome, is_terminal): if is_terminal is true, the request must not proceed further.
fn evaluate_pipeline_cors_and_csrf(
    cfg:  server::ServerPipelineConfig&,
    req:  const http::Request&,
    res:  http::Response&,
    mask: u64 = server::STAGE_INGRESS_CORS_PREFLIGHT | server::STAGE_INGRESS_FETCH_CSRF,
) -> server::PipelineOutcome, bool {
    if (mask & (server::STAGE_INGRESS_CORS_PREFLIGHT | wire::STAGE_SRV_IN_CORS)) != 0 {
        let v_cors = stage_server_cors(cfg.cors_policy, cfg.enable_cors, req, res);
        match v_cors {
            ShortCircuit sc => {
                return cors_short_circuit_outcome(sc.status_code), true;
            },
            _ => {},
        };
    }

    if (mask & (server::STAGE_INGRESS_FETCH_CSRF | wire::STAGE_SRV_IN_CSRF)) != 0 {
        let v_csrf = stage_server_csrf(
            cfg.csrf_guard, cfg.enable_csrf_guard, cfg.target_host[..], req, res, csrf_target_scheme(cfg.tls_enabled),
        );
        match v_csrf {
            ShortCircuit _ => { return server::PipelineOutcome.CsrfRejected, true; },
            _ => {},
        };
    }

    return server::PipelineOutcome.Handled, false;
}

inline fn select_stage_limiter(cfg: server::ServerPipelineConfig&, param_slot: u8) -> security::ShardedGcraLimiter& {
    let s_idx: i64 = param_slot;
    guard s_idx >= 0 && s_idx < cfg.tier_limiters.len else {
        return cfg.limiter;
    }
    let cur_tag = current_pool_thread_tag();
    if cfg.tier_limiter_owner != cur_tag {
        for i in cfg.tier_limiters.len {
            cfg.tier_limiters[i] = -1;
        }
        cfg.tier_limiter_owner = cur_tag;
    }
    let g_idx = cfg.tier_limiters[s_idx] as i64;
    if g_idx >= 0 && g_idx < server::g_tier_limiters.len {
        return server::g_tier_limiters[g_idx];
    }
    guard s_idx < cfg.tier_quotas.len && cfg.tier_quotas[s_idx].limit > 0 else {
        return cfg.limiter;
    }
    let new_idx = server::g_tier_limiters.len;
    server::g_tier_limiters.push(security::new_sharded_limiter(cfg.tier_quotas[s_idx]));
    cfg.tier_limiters[s_idx] = new_idx as i32;
    guard new_idx >= 0 && new_idx < server::g_tier_limiters.len else {
        return cfg.limiter;
    }
    return server::g_tier_limiters[new_idx];
}

fn execute_bound_ingress_stage_verdict<UserStage>(
    cfg:        server::ServerPipelineConfig&,
    b:          const wire::StageBinding&,
    req:        const http::Request&,
    res:        http::Response&,
    ext:        server_internal::RequestExtensions&,
    now_ns:     u64,
    sctx:       server::ServerStageCtx&,
    user_stage: UserStage&,
) -> wire::StageVerdict {
    if b.stage_id >= server::STAGE_ID_USER_0 && b.stage_id <= server::STAGE_ID_USER_3 {
        return server::on_server_custom_slot(user_stage, b.stage_id, b.param_slot, cfg, req, sctx, res);
    }
    match b.stage_id {
        wire::STAGE_ID_SRV_IN_EXPECT_100 => { return stage_server_expect_100(req, res, sctx); },
        wire::STAGE_ID_SRV_IN_EDGE_FILTER => {
            return stage_server_edge_filter(cfg.edge_filter, req, res, ext.canon_url[..]);
        },
        wire::STAGE_ID_SRV_IN_RATELIMIT_IP => {
            let lim .= select_stage_limiter(cfg, b.param_slot);
            return stage_server_ratelimit_ip(lim, cfg.enable_rate_limiter, ext.peer_ip[..], now_ns, res);
        },
        wire::STAGE_ID_SRV_IN_ROUTE_MATCH => {
            var dummy_match = server::RouteMatchResult.NotFound;
            let v = stage_server_route_match(cfg.router, req, ext, dummy_match, res);
            sync_stage_ctx_with_route(sctx, dummy_match);
            return v;
        },
        wire::STAGE_ID_SRV_IN_RATELIMIT_ROUTE => {
            let lim .= select_stage_limiter(cfg, b.param_slot);
            var route_key: u8[..32] = [];
            if sctx.handler_id >= 0 {
                let _ = route_key.try_append("route:");
                (sctx.handler_id as u64).format_u64_dec(route_key);
            }
            let rpath = if route_key.len > 0 {
                route_key[..]
            } else if ext.canon_url.len > 0 {
                ext.canon_url[..]
            } else {
                req.url[..]
            };
            return stage_server_ratelimit_route(lim, cfg.enable_rate_limiter, ext.peer_ip[..], rpath, now_ns, res);
        },
        wire::STAGE_ID_SRV_IN_CORS => { return stage_server_cors(cfg.cors_policy, cfg.enable_cors, req, res); },
        wire::STAGE_ID_SRV_IN_CSRF => {
            return stage_server_csrf(
                cfg.csrf_guard,
                cfg.enable_csrf_guard,
                cfg.target_host[..],
                req,
                res,
                csrf_target_scheme(cfg.tls_enabled),
            );
        },
        wire::STAGE_ID_SRV_IN_AUTH_COOKIE => {
            return stage_server_auth_cookie(cfg.private_jar, req, ext, resolve_auth_wall_ns(now_ns));
        },
        wire::STAGE_ID_SRV_IN_AUTH_JWT => {
            return stage_server_auth_jwt(cfg.jwks, cfg.jwt_options, req, ext, now_ns, res);
        },
        wire::STAGE_ID_SRV_IN_RATELIMIT_SUBJECT => {
            let lim .= select_stage_limiter(cfg, b.param_slot);
            return stage_server_ratelimit_subject(lim, cfg.enable_rate_limiter, ext.auth_subject[..], now_ns, res);
        },
        _ => {},
    };
    return wire::StageVerdict.Continue;
}

fn map_bound_stage_verdict(
    stage_id: u8,
    v:        wire::StageVerdict,
    res:      http::Response&,
) -> server::PipelineOutcome, bool {
    match v {
        Continue => { return server::PipelineOutcome.Handled, false; },
        ShortCircuit sc => {
            if res.status_code == 0 || (res.status_code == 200 && sc.status_code != 200) {
                res.status_code = sc.status_code;
            }
            if stage_id == wire::STAGE_ID_SRV_IN_EXPECT_100 {
                return server::PipelineOutcome.ExpectationFailed, true;
            }
            if stage_id == wire::STAGE_ID_SRV_IN_CORS {
                return cors_short_circuit_outcome(sc.status_code), true;
            }
            let out = match sc.status_code {
                404 => server::PipelineOutcome.RouteNotFound,
                405 => server::PipelineOutcome.MethodNotAllowed,
                429 => server::PipelineOutcome.RateLimited,
                _ => server::PipelineOutcome.CsrfRejected,
            };
            return out, true;
        },
        _ => { return server::PipelineOutcome.CsrfRejected, true; },
    };
}

// Defense(dpop-uniq-and-htu): Rejects duplicate DPoP headers (RFC 9449 Section 4.3) and
// reconstructs absolute http(s)://host+path htu from origin-form req.url.
fn evaluate_server_dpop_auth(
    cfg:     server::ServerPipelineConfig&,
    req:     const http::Request&,
    now_sec: i64,
) -> bool {
    var dpop_count: i64 = 0;
    var dpop_idx:   i64 = -1;
    for &e, ei in req.headers.entries {
        if http::entry_name(req.headers, e).eq_ascii_fold("dpop") {
            dpop_count += 1;
            dpop_idx = ei;
        }
    }
    guard dpop_count == 1 && dpop_idx >= 0 && dpop_idx < req.headers.entries.len else {
        return false;
    }
    let dpop_jwt = http::entry_value(req.headers, req.headers.entries[dpop_idx]);
    guard dpop_jwt.len > 0 else { return false; }
    var target_uri: u8[..2048] = [];
    let raw_htu = req.url[..];
    var use_target = false;
    if raw_htu.len > 0 && raw_htu[0] == '/' {
        let host_hdr = http::header(req, "host").trim_lws();
        let auth_pseudo = http::header(req, ":authority").trim_lws();
        let eff_host = if auth_pseudo.len > 0 { auth_pseudo } else { host_hdr };
        let scheme = if req.is_https || cfg.tls_enabled { "https://" } else { "http://" };
        let q_pos = raw_htu.index_of_byte('?');
        let f_pos = raw_htu.index_of_byte('#');
        var p_end = raw_htu.len;
        if q_pos >= 0 && q_pos < p_end { p_end = q_pos; }
        if f_pos >= 0 && f_pos < p_end { p_end = f_pos; }
        guard eff_host.len > 0 && target_uri.try_append(scheme) &&
            target_uri.try_append(eff_host) && target_uri.try_append(raw_htu[..p_end]) else {
            return false;
        }
        use_target = true;
    }
    let auth_hdr = http::header(req, rfc::HEADER_AUTHORIZATION).trim_lws();
    let dpop_tok_rest, is_dpop_auth = auth_hdr.strip_prefix_fold("dpop ");
    let access_tok = if is_dpop_auth { dpop_tok_rest.trim_lws() } else { "" };
    let htu = if use_target { target_uri[..] } else { raw_htu };
    return auth::verify_dpop_proof_with_replay_cache(
        cfg.dpop_replay_cache, dpop_jwt, cfg.dpop_public_key[..],
        req.method[..], htu, now_sec, access_tok,
    );
}

fn evaluate_server_integrity_and_crypto(
    cfg:    server::ServerPipelineConfig&,
    req:    const http::Request&,
    now_ns: u64,
    res:    http::Response&,
) -> bool {
    if cfg.verify_request_digest
        && http::has_header(req, rfc::HEADER_CONTENT_DIGEST)
        && !http::verify_request_content_digest(req) {
        set_pipeline_error_status(
            cfg, res, rfc::STATUS_BAD_REQUEST, "Bad Request", "Content-Digest verification failed",
        );
        return false;
    }
    if cfg.verify_request_digest
        && http::has_header(req, rfc::HEADER_REPR_DIGEST)
        && !http::verify_request_repr_digest(req) {
        set_pipeline_error_status(
            cfg, res, rfc::STATUS_BAD_REQUEST, "Bad Request", "Repr-Digest verification failed",
        );
        return false;
    }
    let now_sec = resolve_auth_wall_sec(now_ns);
    if cfg.dpop_public_key.len > 0 && !evaluate_server_dpop_auth(cfg, req, now_sec) {
        res.status_code = rfc::STATUS_UNAUTHORIZED;
        return false;
    }
    if cfg.sig_public_key.len > 0 {
        if !http::verify_request_ed25519(req, cfg.sig_key_id[..], cfg.sig_public_key[..], now_sec) {
            res.status_code = rfc::STATUS_UNAUTHORIZED;
            return false;
        }
    }
    return true;
}

// Executes pre-handler ingress stages matching the effective PSO or server ingress mask.
// Returns (outcome, is_terminal): if is_terminal is true, the request must not proceed further.
fn dispatch_ingress_pipeline<UserStage>(
    cfg:        server::ServerPipelineConfig&,
    req:        const http::Request&,
    res:        http::Response&,
    ext:        server_internal::RequestExtensions&,
    mask:       u64,
    now_ns:     u64,
    sctx:       server::ServerStageCtx&,
    user_stage: UserStage&,
) -> server::PipelineOutcome, bool {
    // Defense(pipeline-custom-enforce): Computes ran_mask during custom_bindings so omitted PSO
    // security stages still execute instead of silently bypassing JWT/CSRF/CORS/rate limits.
    var ran_mask = 0 as u64;
    var ran_edge_filter = false;
    if cfg.wire_pipeline.has_custom_order {
        let custom_out, is_term, did_run, did_ef = dispatch_custom_stage_bindings(
            cfg, req, res, ext, now_ns, sctx, user_stage,
        );
        guard !is_term else { return custom_out, true; }
        ran_mask = did_run;
        ran_edge_filter = did_ef;
    }
    let rem_mask = mask & (0xFFFFFFFFFFFFFFFF ^ ran_mask);

    // Stage: Expect 100-continue validation (RFC 9110 Section 10.1.1)
    if (rem_mask & server::STAGE_INGRESS_EXPECT_100) != 0 &&
        (req.presence_mask == 0 || (req.presence_mask & http::HDR_PRESENCE_EXPECT) != 0) {
        let out, term = map_bound_stage_verdict(
            wire::STAGE_ID_SRV_IN_EXPECT_100, stage_server_expect_100(req, res, sctx), res,
        );
        guard !term else { return out, true; }
    }

    // Stage: EdgeFilter L7 inspection
    if !ran_edge_filter && cfg.edge_filter.rules.len > 0 {
        let ef_out, ef_term = map_bound_stage_verdict(
            wire::STAGE_ID_SRV_IN_EDGE_FILTER,
            stage_server_edge_filter(cfg.edge_filter, req, res, ext.canon_url[..]),
            res,
        );
        guard !ef_term else { return ef_out, true; }
    }

    // Stage: Global GCRA IP rate limiter
    if cfg.enable_rate_limiter && (rem_mask & server::STAGE_INGRESS_IP_RATELIMIT) != 0 {
        let out, term = map_bound_stage_verdict(
            wire::STAGE_ID_SRV_IN_RATELIMIT_IP,
            stage_server_ratelimit_ip(cfg.limiter, cfg.enable_rate_limiter, ext.peer_ip[..], now_ns, res),
            res,
        );
        guard !term else { return out, true; }
    }

    // Stage: Per-route GCRA rate limiter
    // Defense(ratelimit-route-key): Keys per-route GCRA buckets on matched handler_id rather than
    // raw URL path so parameterized routes (/users/1, /users/2) share one bucket.
    if cfg.enable_rate_limiter && (rem_mask & server::STAGE_INGRESS_ROUTE_RATELIMIT) != 0 {
        var route_key: u8[..32] = [];
        if sctx.handler_id >= 0 {
            let _ = route_key.try_append("route:");
            (sctx.handler_id as u64).format_u64_dec(route_key);
        }
        let rpath = if route_key.len > 0 { route_key[..] } else { ext.canon_url[..] };
        let out, term = map_bound_stage_verdict(
            wire::STAGE_ID_SRV_IN_RATELIMIT_ROUTE,
            stage_server_ratelimit_route(
                cfg.limiter, cfg.enable_rate_limiter, ext.peer_ip[..], rpath, now_ns, res,
            ),
            res,
        );
        guard !term else { return out, true; }
    }

    // Stage: CORS preflight and Fetch Metadata CSRF isolation
    let cors_csrf_mask = rem_mask & (server::STAGE_INGRESS_CORS_PREFLIGHT | server::STAGE_INGRESS_FETCH_CSRF);
    if cors_csrf_mask != 0 && (cfg.enable_cors || cfg.enable_csrf_guard) {
        let sec_outcome, is_term = evaluate_pipeline_cors_and_csrf(cfg, req, res, cors_csrf_mask);
        guard !is_term else { return sec_outcome, true; }
    }

    // Stage: Authenticated session cookie decryption
    if (rem_mask & server::STAGE_INGRESS_AUTH_COOKIE) != 0 {
        let _ = stage_server_auth_cookie(cfg.private_jar, req, ext, resolve_auth_wall_ns(now_ns));
    }

    // Stage: JWT Bearer token verification
    if (rem_mask & server::STAGE_INGRESS_AUTH_JWT) != 0 {
        let out, term = map_bound_stage_verdict(
            wire::STAGE_ID_SRV_IN_AUTH_JWT,
            stage_server_auth_jwt(cfg.jwks, cfg.jwt_options, req, ext, now_ns, res),
            res,
        );
        guard !term else { return out, true; }
    }

    if cfg.verify_request_digest || cfg.dpop_public_key.len > 0 || cfg.sig_public_key.len > 0 {
        if !evaluate_server_integrity_and_crypto(cfg, req, now_ns, res) {
            return server::PipelineOutcome.CsrfRejected, true;
        }
    }

    return server::PipelineOutcome.Handled, false;
}

fn maybe_store_server_route_cache(
    cfg:         server::ServerPipelineConfig&,
    req:         const http::Request&,
    now_ns:      u64,
    res:         http::Response&,
    handler_id:  i32,
    egress_mask: u64,
    canon_url:   const u8[:] = "",
) {
    guard (egress_mask & wire::STAGE_SRV_OUT_CACHE_STORE) != 0 &&
          handler_id >= 0 && req.method[..] == "GET" &&
          !has_route_cache_blocking_request_headers(req) else {
        cfg.route_cache.is_updating = false;
        return;
    }
    if http::get_inline(req.headers, http::WellKnownHeader.CacheControl).len > 0 {
        let req_cc = http::parse_cache_control_headers(
            req.headers,
            http::CacheControlParseOptions { is_request: true, ignore_cargo_cult: true },
        );
        guard !req_cc.is_no_store() else {
            cfg.route_cache.is_updating = false;
            return;
        }
    }
    let now_ms, _ = goose_core::div_rem_u64(now_ns, 1000000);
    var cache_key: u8[..256] = [];
    guard build_route_cache_key(req, cache_key, canon_url) else {
        cfg.route_cache.is_updating = false;
        return;
    }
    let _ = stage_server_cache_store(cfg.route_cache, now_ms, res, handler_id, cache_key[..]);
}

// Dispatches route payloads and headers registered in `cfg.router.static_payloads` for `handler_id`.
fn apply_route_payload(cfg: const server::ServerPipelineConfig&, handler_id: i32, res: http::Response&) {
    let _ = get_static_route_payload(cfg.router, handler_id, res);
}

fn try_serve_route_cache_hit<F>(
    cfg:    server::ServerPipelineConfig&,
    req:    const http::Request&,
    now_ns: u64,
    res:    http::Response&,
    f:      const F&,
    e_idx:  i64,
) -> bool {
    guard e_idx >= 0 && e_idx < cfg.ext_pool.slots.len else { return false; }
    let wants_cookie = (f.entries_mask & server_internal::ENTRY_COOKIES) != 0;
    let cookie_unpopulated = (cfg.ext_pool.slots[e_idx].populated_entries & server_internal::ENTRY_COOKIES) == 0;
    if wants_cookie && cookie_unpopulated {
        let _ = stage_server_auth_cookie(cfg.private_jar, req, cfg.ext_pool.slots[e_idx], resolve_auth_wall_ns(now_ns));
    }
    guard e_idx < cfg.ext_pool.slots.len else { return false; }
    let slot .= cfg.ext_pool.slots[e_idx];
    let canon_url = slot.canon_url[..];
    guard (f.ingress_mask & wire::STAGE_SRV_IN_CACHE_LOOKUP) != 0 else { return false; }
    let c_v = stage_server_cache_lookup(cfg.route_cache, req, now_ns / 1000000, res, f.handler_id, canon_url);
    return match c_v { ShortCircuit _ => true, _ => false };
}

fn execute_found_route_handler<UserStage, F>(
    cfg:          server::ServerPipelineConfig&,
    req:          const http::Request&,
    now_ns:       u64,
    res:          http::Response&,
    out_future:   server_internal::InlineHandlerFuture&,
    f:            const F&,
    ext_slot_idx: i32,
    sctx:         server::ServerStageCtx&,
    user_stage:   UserStage&,
) -> server::PipelineOutcome {
    if req.method[..] == rfc::METHOD_QUERY && http::header(req, rfc::HEADER_CONTENT_TYPE).len == 0 {
        res.status_code = rfc::STATUS_BAD_REQUEST;
        return server::PipelineOutcome.Handled;
    }

    let e_idx: i64 = ext_slot_idx;
    guard e_idx >= 0 && e_idx < cfg.ext_pool.slots.len else {
        return server::PipelineOutcome.CsrfRejected;
    }
    if cfg.route_cache.is_valid && try_serve_route_cache_hit(cfg, req, now_ns, res, f, e_idx) {
        out_future = server_internal::new_inline_handler_future(f.handler_id as u16);
        server_internal::complete_inline_future(out_future);
        return server::PipelineOutcome.Handled;
    }

    let _prof_h = server_prof::lit_prof_enter("stage.handler");
    out_future = server_internal::new_inline_handler_future(f.handler_id as u16);

    res.status_code = 0;
    sctx.is_pending = false;
    let route_v = server::on_server_stage(user_stage, wire::ServerHookPhase.RouteHandler, cfg, req, sctx, res);
    match route_v {
        ShortCircuit sc => {
            if res.status_code == 0 {
                res.status_code = sc.status_code as i32;
            }
        },
        Abort _ => {
            server_prof::lit_prof_leave(_prof_h);
            cfg.route_cache.is_updating = false;
            return server::PipelineOutcome.CsrfRejected;
        },
        _ => {},
    };

    if sctx.is_pending {
        server_prof::lit_prof_leave(_prof_h);
        cfg.route_cache.is_updating = false;
        return server::PipelineOutcome.Pending;
    }
    server_internal::complete_inline_future(out_future);

    if res.status_code == 0 {
        res.status_code = rfc::STATUS_OK;
        apply_route_payload(cfg, f.handler_id, res);
    }
    server_prof::lit_prof_leave(_prof_h);
    if cfg.route_cache.is_valid || cfg.route_cache.is_updating {
        if e_idx >= 0 && e_idx < cfg.ext_pool.slots.len {
            let end_slot .= cfg.ext_pool.slots[e_idx];
            maybe_store_server_route_cache(cfg, req, now_ns, res, f.handler_id, f.egress_mask, end_slot.canon_url[..]);
        } else {
            cfg.route_cache.is_updating = false;
        }
    }
    return server::PipelineOutcome.Handled;
}

fn dispatch_matched_route<UserStage>(
    cfg:          server::ServerPipelineConfig&,
    req:          const http::Request&,
    now_ns:       u64,
    res:          http::Response&,
    out_future:   server_internal::InlineHandlerFuture&,
    match_res:    server::RouteMatchResult,
    ext_slot_idx: i32,
    sctx:         server::ServerStageCtx&,
    user_stage:   UserStage&,
) -> server::PipelineOutcome {
    match match_res {
        NotFound => {
            set_pipeline_error_status(
                cfg, res, rfc::STATUS_NOT_FOUND, "Not Found", "The requested resource was not found",
            );
            return server::PipelineOutcome.RouteNotFound;
        },
        MethodNotAllowed mna => {
            set_pipeline_error_status(
                cfg, res, rfc::STATUS_METHOD_NOT_ALLOWED, "Method Not Allowed", "The HTTP method is not allowed",
            );
            http::set_header(res, rfc::HEADER_ALLOW, mna.allow_header[..]);
            return server::PipelineOutcome.MethodNotAllowed;
        },
        OptionsStar opt => {
            res.status_code = rfc::STATUS_OK;
            http::set_header(res, rfc::HEADER_ALLOW, opt.allow_header[..]);
            return server::PipelineOutcome.Handled;
        },
        Found f => {
            return execute_found_route_handler(
                cfg, req, now_ns, res, out_future, f, ext_slot_idx, sctx, user_stage,
            );
        },
    };
}

// RFC 9110 Section 9.3.2: HEAD - Suppress body for HEAD requests while preserving Content-Length.
// Defense(head-suppress-after-egress): Defers HEAD body suppression until after
// dispatch_egress_pipeline and PreSerialize; clearing res.body earlier breaks ETag, 304, and
// Content-Encoding (RFC 9110 Section 9.3.2).
inline fn handle_head_method_suppression(req_method: const u8[:], res: http::Response&) {
    guard req_method.len == 4 && req_method == rfc::METHOD_HEAD else { return; }
    if http::header(res, rfc::HEADER_CONTENT_LENGTH).len == 0 && res.body.len > 0 {
        var cl_buf: u8[..32] = [];
        res.body.len.format_i64_dec(cl_buf);
        http::set_header(res, rfc::HEADER_CONTENT_LENGTH, cl_buf[..]);
    }
    res.body.clear();
}

// Resolves the effective pipeline mask from route match result and server capabilities.
inline fn resolve_route_effective_pso(res: server::RouteMatchResult, caps: u64) -> u64 {
    return match res {
        Found f => f.pso_mask & caps,
        _ => (server::DEFAULT_ROUTE_PSO_MASK | server::STAGE_INGRESS_CORS_PREFLIGHT) & caps,
    };
}

// Updates `sctx` fields (`handler_id`, `entries_mask`, `ingress_mask`, `egress_mask`) from `match_res`.
inline fn sync_stage_ctx_with_route(sctx: server::ServerStageCtx&, match_res: server::RouteMatchResult) {
    let stream_bits = sctx.ingress_mask & (wire::STAGE_SRV_IN_CONTENT_DIGEST | wire::STAGE_SRV_IN_DECOMPRESS);
    match match_res {
        Found f => {
            sctx.handler_id = f.handler_id;
            sctx.entries_mask = f.entries_mask;
            sctx.ingress_mask = f.ingress_mask | stream_bits;
            sctx.egress_mask = f.egress_mask;
        },
        _ => {},
    };
}

fn resolve_pipeline_route_match(
    cfg:  server::ServerPipelineConfig&,
    req:  const http::Request&,
    ext:  server_internal::RequestExtensions&,
    sctx: server::ServerStageCtx&,
    res:  http::Response&,
) -> server::RouteMatchResult {
    var match_res = server::RouteMatchResult.NotFound;
    let saved_status = res.status_code;
    let rm_v = stage_server_route_match(cfg.router, req, ext, match_res, res);
    match rm_v {
        ShortCircuit sc => {
            res.status_code = saved_status;
            if sc.status_code == 405 {
                http::remove_header(res, rfc::HEADER_ALLOW);
            }
        },
        _ => {},
    };
    sync_stage_ctx_with_route(sctx, match_res);
    return match_res;
}

inline fn is_body_verdict_continue(v: wire::StageVerdict, res: http::Response&) -> bool {
    match v {
        Continue => { return true; },
        _ => {
            if res.status_code < rfc::STATUS_BAD_REQUEST {
                res.status_code = rfc::STATUS_BAD_REQUEST;
            }
            return false;
        },
    };
}

fn verify_pipeline_body_stream<UserStage>(
    cfg:        server::ServerPipelineConfig&,
    req:        const http::Request&,
    sctx:       server::ServerStageCtx&,
    res:        http::Response&,
    user_stage: UserStage&,
) -> bool {
    let stream_bits = wire::STAGE_SRV_IN_CONTENT_DIGEST | wire::STAGE_SRV_IN_DECOMPRESS;
    guard (sctx.ingress_mask & stream_bits) != 0 else {
        return true;
    }
    let has_body_hdr = http::has_header(req, rfc::HEADER_CONTENT_DIGEST)
        || http::has_header(req, rfc::HEADER_CONTENT_ENCODING);
    guard req.body.len > 0 || has_body_hdr else {
        return true;
    }
    var body_stream, ok_bs = server::begin_server_body_stream(req, sctx.ingress_mask);
    guard ok_bs else {
        res.status_code = rfc::STATUS_BAD_REQUEST;
        return false;
    }
    guard is_body_verdict_continue(
        feed_server_body_chunk(cfg, body_stream, req, sctx, req.body[..], true, res), res,
    ) else {
        return false;
    }
    return is_body_verdict_continue(
        server::on_server_stage(user_stage, wire::ServerHookPhase.BodyChunk, cfg, req, sctx, res), res,
    );
}

// Finalizes slowloris request lifecycle tracking.
inline fn notify_pipeline_timer_end(timer_enabled: bool, timer: server_internal::ConnectionTimer&) {
    if timer_enabled {
        server_internal::notify_request_end(timer);
    }
}

fn complete_pipeline_egress_and_hooks<UserStage>(
    cfg:           server::ServerPipelineConfig&,
    req:           const http::Request&,
    now_ns:        u64,
    res:           http::Response&,
    ext_slot_idx:  i32,
    effective_pso: u64,
    outcome:       server::PipelineOutcome,
    sctx:          server::ServerStageCtx&,
    user_stage:    UserStage&,
) -> server::PipelineOutcome {
    sctx.outcome = outcome;
    if outcome != server::PipelineOutcome.Handled || res.status_code >= 400 {
        let err_v = server::on_server_stage(user_stage, wire::ServerHookPhase.OnError, cfg, req, sctx, res);
        match err_v {
            ShortCircuit sc => {
                res.status_code = if res.status_code != 0 { res.status_code } else { sc.status_code as i32 };
            },
            _ => {},
        };
    }

    if outcome == server::PipelineOutcome.Handled {
        dispatch_egress_pipeline(cfg, req, res, effective_pso, now_ns, ext_slot_idx);
        let user_out_v = server::on_server_stage(user_stage, wire::ServerHookPhase.PreSerialize, cfg, req, sctx, res);
        match user_out_v {
            ShortCircuit sc => {
                res.status_code = sc.status_code as i32;
            },
            _ => {},
        };
    }

    handle_head_method_suppression(req.method[..], res);
    let _ = server::on_server_stage(user_stage, wire::ServerHookPhase.AfterResponse, cfg, req, sctx, res);
    return outcome;
}

fn finalize_post_auth_and_egress<UserStage>(
    cfg:           server::ServerPipelineConfig&,
    req:           const http::Request&,
    now_ns:        u64,
    res:           http::Response&,
    out_future:    server_internal::InlineHandlerFuture&,
    match_res:     server::RouteMatchResult,
    ext_slot_idx:  i32,
    effective_pso: u64,
    sctx:          server::ServerStageCtx&,
    user_stage:    UserStage&,
) -> server::PipelineOutcome {
    defer handle_head_method_suppression(req.method[..], res);
    guard verify_pipeline_body_stream(cfg, req, sctx, res, user_stage) else {
        return server::PipelineOutcome.CsrfRejected;
    }
    var outcome = server::PipelineOutcome.Handled;
    var skip_route = false;
    let user_in_v = server::on_server_stage(user_stage, wire::ServerHookPhase.PostAuth, cfg, req, sctx, res);
    match user_in_v {
        ShortCircuit sc => {
            if res.status_code == 0 {
                res.status_code = sc.status_code as i32;
            }
            skip_route = true;
        },
        Abort _ => {
            outcome = server::PipelineOutcome.CsrfRejected;
            skip_route = true;
        },
        _ => {},
    };

    if !skip_route {
        outcome = dispatch_matched_route(
            cfg, req, now_ns, res, out_future, match_res, ext_slot_idx, sctx, user_stage,
        );
    }
    if outcome == server::PipelineOutcome.Pending {
        sctx.outcome = server::PipelineOutcome.Pending;
        return server::PipelineOutcome.Pending;
    }

    return complete_pipeline_egress_and_hooks(
        cfg, req, now_ns, res, ext_slot_idx, effective_pso, outcome, sctx, user_stage,
    );
}

// Executes ordered `StageBinding` entries in `cfg.wire_pipeline.custom_bindings`.
// Returns (outcome, is_terminal): if is_terminal is true, the request must not proceed further.
fn dispatch_custom_stage_bindings<UserStage>(
    cfg:        server::ServerPipelineConfig&,
    req:        const http::Request&,
    res:        http::Response&,
    ext:        RequestExtensions&,
    now_ns:     u64,
    sctx:       server::ServerStageCtx&,
    user_stage: UserStage&,
) -> server::PipelineOutcome, bool, u64, bool {
    var ran_mask = 0 as u64;
    var ran_edge_filter = false;
    for &b in cfg.wire_pipeline.custom_bindings {
        match b.stage_id {
            wire::STAGE_ID_SRV_IN_EXPECT_100 => { ran_mask |= server::STAGE_INGRESS_EXPECT_100; },
            wire::STAGE_ID_SRV_IN_EDGE_FILTER => { ran_edge_filter = true; },
            wire::STAGE_ID_SRV_IN_RATELIMIT_IP => { ran_mask |= server::STAGE_INGRESS_IP_RATELIMIT; },
            wire::STAGE_ID_SRV_IN_RATELIMIT_ROUTE => { ran_mask |= server::STAGE_INGRESS_ROUTE_RATELIMIT; },
            wire::STAGE_ID_SRV_IN_CORS => { ran_mask |= server::STAGE_INGRESS_CORS_PREFLIGHT; },
            wire::STAGE_ID_SRV_IN_CSRF => { ran_mask |= server::STAGE_INGRESS_FETCH_CSRF; },
            wire::STAGE_ID_SRV_IN_AUTH_COOKIE => { ran_mask |= server::STAGE_INGRESS_AUTH_COOKIE; },
            wire::STAGE_ID_SRV_IN_AUTH_JWT => { ran_mask |= server::STAGE_INGRESS_AUTH_JWT; },
            _ => {},
        };
        let v = execute_bound_ingress_stage_verdict(cfg, b, req, res, ext, now_ns, sctx, user_stage);
        let outcome, is_term = map_bound_stage_verdict(b.stage_id, v, res);
        guard !is_term else { return outcome, true, ran_mask, ran_edge_filter; }
    }
    return server::PipelineOutcome.Handled, false, ran_mask, ran_edge_filter;
}
