// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Top-level client request execution entrypoint with interceptors, retries, and circuit breaking.
namespace wing_client;

import std;
import core;
import rfc.http;
import http.request;
import http.response;
import http.headers;
import net.retry;
import client.interceptor;
import client.client;
import client.internal;
import .hop_auth_internal;
import .hop_context_internal;
import .pipeline_internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;

fn zeroize_secret_request_bufs(req: http::Request&, is_secret: bool) {
    if is_secret {
        core::secure_zeroize_slice(req.body[..]);
        core::secure_zeroize_slice(req.rewind_buf[..]);
    }
}

fn advance_retry_clock(session: Client&, sleep_ms: i64) {
    if session.virtual_clock_us > 0 {
        let delta_us = core::mul_sat_i64(sleep_ms, 1000);
        session.virtual_clock_us = core::add_sat_i64(session.virtual_clock_us, delta_us);
    } else if core::sim_clock_is_active() {
        let _ = core::sim_clock_advance(core::mul_sat_i64(sleep_ms, 1000000));
    }
}

fn run_request_attempt(
    session:     Client&,
    eff_url:     const u8[:],
    target_host: const u8[:],
    attempts:    i32,
    now_ns:      i64,
    final_req:   http::Request&,
    out_arena:   http::OverflowArena&,
) -> http::Response, http::Error {
    final_req.rewindable = final_req.rewindable && !final_req.is_secret_body;
    final_req.disallow_early_data = final_req.disallow_early_data || attempts > 0;
    apply_app_interceptors_request(
        session.pipeline,
        final_req,
        effective_clock_us(session),
        eff_url,
        session.base_url[..],
    );
    let resp, err = client_internal::execute_request_inner_with_arena(session, final_req, out_arena);
    client_internal::evaluate_response_retry_after(session, target_host, resp, now_ns);
    return resp, err;
}

// Executes an HTTP request through application interceptors, retry budgets, circuit breakers,
// and the composable L7 client stage pipeline, spilling oversized (> 8 KB) response headers
// into caller-owned `out_arena`.
fn execute_request_with_arena(
    session:   Client&,
    req:       const http::Request&,
    out_arena: http::OverflowArena&,
) -> http::Response, http::Error {
    let start_us = effective_clock_us(session);
    let now_ns = core::mul_sat_i64(start_us, 1000);

    var eff_url_buf: u8[..2048] = [];
    client_internal::build_effective_url(
        session.base_url[..], req.url[..], req.query_params[..], eff_url_buf,
    );
    let parsed_url, url_err = core::parse_url(eff_url_buf[..]);
    let target_host = if url_err == core::UrlParseError.None { parsed_url.host() } else { "" };
    if target_host.len > 0 && net::is_host_circuit_broken(session.circuit_breaker, target_host, now_ns) {
        let err_cb = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "circuit_breaker", "host circuit broken by Retry-After",
        );
        return http::Response { status_code: rfc::STATUS_SERVICE_UNAVAILABLE, .. }, err_cb;
    }
    net::record_primary_request(session.retry_budget, now_ns);

    let retry_pol, has_retry = find_retry_policy(session.pipeline);
    let max_retries_clamped = clamp(if has_retry { retry_pol.max_retries as i64 } else { 0 }, 0, 1000000);
    let max_attempts = max(max_retries_clamped, 3) + 1;
    var prev_sleep_ms: i64 = 0;
    var rng = core::WyRand { state: (start_us as u64) ^ 0x9E3779B97F4A7C15 };
    var final_req = copy(req);
    defer zeroize_secret_request_bufs(final_req, req.is_secret_body);
    var final_resp = http::Response { .. };
    var final_err = http::Error { .. };
    for attempt_idx in max_attempts {
        let attempts = attempt_idx as i32;
        if attempt_idx > 0 {
            zeroize_secret_request_bufs(final_req, req.is_secret_body);
            final_req = copy(req);
        }
        let resp, err = run_request_attempt(
            session, eff_url_buf[..], target_host, attempts, now_ns, final_req, out_arena,
        );
        final_resp = copy(resp);
        final_err = err;
        let retry = client_internal::should_retry_request(
            final_resp.status_code, final_err, final_req.method[..], final_req,
            attempts, has_retry, retry_pol.max_retries, retry_pol.retry_on_5xx,
        );
        if retry && net::allow_retry_budget(session.retry_budget, now_ns) {
            let sleep_ms = net::compute_backoff_jitter_ms(session.backoff_config, attempts, prev_sleep_ms, rng.state);
            advance_retry_clock(session, sleep_ms);
            continue;
        }
        break;
    }

    let total_dur_us = core::sub_sat_i64(effective_clock_us(session), start_us);
    client_internal::apply_app_interceptors_response(session.pipeline, final_req, final_resp, final_err, total_dur_us);
    client_internal::record_client_har_telemetry(session, final_req, final_resp, total_dur_us);
    return final_resp, final_err;
}

// Executes an HTTP request through application interceptors, retry budgets, circuit breakers,
// and the composable L7 client stage pipeline.
fn execute_request(session: Client&, req: const http::Request&) -> http::Response, http::Error {
    var scratch_arena = http::OverflowArena { .. };
    return execute_request_with_arena(session, req, scratch_arena);
}
