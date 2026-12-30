// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Top-level client request execution entrypoint with interceptors, retries, and circuit breaking.
// ============================================================================
// Client Request Execution (client/session/exec.goose)
// ----------------------------------------------------------------------------
//   execute_request / execute_request_with_arena
//     -> apply_app_interceptors_request -> run_retry_attempt_loop
//     -> apply_attempt_deadline_budget -> execute_request_inner_with_arena
//     -> zeroize_secret_request_bufs / apply_app_interceptors_response
//
// Usage:
//   let resp, err = client::execute_request(session, req);
// ============================================================================
namespace wing_client;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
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
    guard sleep_ms > 0 else { return; }
    if session.virtual_clock_us > 0 {
        let delta_us = goose_core::mul_sat_i64(sleep_ms, 1000);
        session.virtual_clock_us = goose_core::add_sat_i64(session.virtual_clock_us, delta_us);
        return;
    }
    core::sleep(core::Duration { nanos: goose_core::mul_sat_i64(sleep_ms, 1000000) });
}

fn compute_effective_retry_delay_ms(
    session:       const Client&,
    resp:          const http::Response&,
    attempts:      i32,
    prev_sleep_ms: i64,
    rng_state:     u64&,
    now_ns:        i64,
) -> i64 {
    let backoff_ms = net::compute_backoff_jitter_ms(session.backoff_config, attempts, prev_sleep_ms, rng_state);
    guard resp.status_code == rfc::STATUS_TOO_MANY_REQUESTS ||
        resp.status_code == rfc::STATUS_SERVICE_UNAVAILABLE else {
        return backoff_ms;
    }
    let ra_val = resp.header("Retry-After");
    guard ra_val.len > 0 else { return backoff_ms; }
    let wait_ms, ok_ra = net::parse_retry_after_ms(ra_val, div_euclid(now_ns, 1000000));
    guard ok_ra && wait_ms > 0 else { return backoff_ms; }
    return max(backoff_ms, wait_ms);
}

fn resolve_final_hop_host(resp: const http::Response&, fallback: const u8[:]) -> u8[..280] {
    var ra_url_buf: u8[..2048] = [];
    var has_ra_url = false;
    if resp.effective_url.len > 0 {
        has_ra_url = ra_url_buf.try_set(resp.effective_url[..]);
    } else {
        for &hop_u in resp.url_chain {
            has_ra_url = ra_url_buf.try_set(hop_u[..]);
        }
    }
    var out: u8[..280] = [];
    let parsed, p_err = url::parse(ra_url_buf[..]);
    if has_ra_url && p_err == url::ParseError.None && parsed.valid && out.try_set(parsed.host()) {
        return out;
    }
    if !out.try_set(fallback) {
        out.clear();
    }
    return out;
}

fn run_request_attempt(
    session:     Client&,
    eff_url:     const u8[:],
    target_host: const u8[:],
    attempts:    i32,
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
    let post_ns = goose_core::mul_sat_i64(effective_clock_us(session), 1000);
    let ra_host = resolve_final_hop_host(resp, target_host);
    client_internal::evaluate_response_retry_after(session, ra_host[..], resp, post_ns);
    return resp, err;
}

fn apply_attempt_deadline_budget(
    deadline_ns: i64,
    now_ns:      i64,
    final_req:   http::Request&,
    final_err:   http::Error&,
) -> bool {
    guard deadline_ns > 0 else { return true; }
    let rem_ms = div_euclid(goose_core::sub_sat_i64(deadline_ns, now_ns), 1000000);
    guard rem_ms > 0 else {
        if http::ok(final_err) {
            final_err = http::make_error(rfc::STATUS_GATEWAY_TIMEOUT, "timeout", "request deadline exceeded");
        }
        return false;
    }
    final_req.timeout = rem_ms;
    return true;
}

struct RetryLoopCtx {
    eff_url:           const u8[:] = "",
    target_host:       const u8[:] = "",
    deadline_ns:       i64         = 0,
    retry_deadline_ns: i64         = 0,
    max_attempts:      i64         = 0,
    retry_pol:         RetryPolicy = RetryPolicy { .. },
    has_retry:         bool        = false,
}

fn run_retry_attempt_loop(
    session:    Client&,
    req:        const http::Request&,
    loop_ctx:   const RetryLoopCtx&,
    rng:        goose_core::WyRand&,
    out_arena:  http::OverflowArena&,
    final_req:  http::Request&,
    final_resp: http::Response&,
    final_err:  http::Error&,
) {
    var prev_sleep_ms: i64 = 0;
    let max_us_to_ns = goose_core::I64_MAX / 1000;
    let max_ms_to_ns = goose_core::I64_MAX / 1000000;
    for attempt_idx in loop_ctx.max_attempts {
        let clk_us = effective_clock_us(session);
        var now_ns = if clk_us >= max_us_to_ns { goose_core::I64_MAX } else if clk_us <= 0 { 0 } else { clk_us * 1000 };
        if attempt_idx > 0 {
            zeroize_secret_request_bufs(final_req, req.is_secret_body);
            var reset_req = copy(req);
            defer zeroize_secret_request_bufs(reset_req, req.is_secret_body);
            final_req = copy(reset_req);
        }
        guard apply_attempt_deadline_budget(loop_ctx.deadline_ns, now_ns, final_req, final_err) else { break; }
        let attempts = attempt_idx as i32;
        let resp, err = run_request_attempt(
            session, loop_ctx.eff_url, loop_ctx.target_host, attempts, final_req, out_arena,
        );
        final_resp = copy(resp);
        final_err = err;
        let clk_us2 = effective_clock_us(session);
        now_ns = if clk_us2 >= max_us_to_ns { goose_core::I64_MAX } else if clk_us2 <= 0 { 0 } else { clk_us2 * 1000 };
        let ra_host = resolve_final_hop_host(final_resp, "");
        let target_cb = loop_ctx.target_host.len > 0 &&
            net::is_host_circuit_broken(session.circuit_breaker, loop_ctx.target_host, now_ns);
        let final_cb = ra_host.len > 0 &&
            net::is_host_circuit_broken(session.circuit_breaker, ra_host[..], now_ns);
        guard !target_cb && !final_cb else { break; }
        let retry = client_internal::should_retry_request(
            final_resp.status_code, final_err, final_req.method[..], final_req,
            attempts, loop_ctx.has_retry, loop_ctx.retry_pol,
        );
        guard retry && net::allow_retry_budget(session.retry_budget, now_ns) else { break; }
        let sleep_ms = compute_effective_retry_delay_ms(
            session, final_resp, attempts, prev_sleep_ms, rng.state, now_ns,
        );
        let sleep_ns = if sleep_ms >= max_ms_to_ns {
            goose_core::I64_MAX
        } else if sleep_ms <= 0 {
            0
        } else {
            sleep_ms * 1000000
        };
        if loop_ctx.deadline_ns > 0 && (now_ns >= loop_ctx.deadline_ns || sleep_ns >= loop_ctx.deadline_ns - now_ns) {
            break;
        }
        if loop_ctx.retry_deadline_ns > 0 &&
            (now_ns >= loop_ctx.retry_deadline_ns || sleep_ns >= loop_ctx.retry_deadline_ns - now_ns) {
            break;
        }
        prev_sleep_ms = sleep_ms;
        advance_retry_clock(session, sleep_ms);
    }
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
    let now_ns = goose_core::mul_sat_i64(start_us, 1000);
    let eff_timeout_ms = if req.timeout > 0 { req.timeout } else { session.timeout_ms };
    let deadline_ns: i64 = if eff_timeout_ms > 0 {
        goose_core::add_sat_i64(now_ns, goose_core::mul_sat_i64(eff_timeout_ms, 1000000))
    } else {
        0
    };

    var eff_url_buf: u8[..2048] = [];
    if !client_internal::build_effective_url(
        session.base_url[..], req.url[..], req.query_params[..], eff_url_buf,
    ) {
        let err_url = http::make_error(
            rfc::STATUS_BAD_REQUEST, "url_parse", "effective request url exceeds capacity",
        );
        return http::Response { status_code: rfc::STATUS_BAD_REQUEST, .. }, err_url;
    }
    let parsed_url, url_err = url::parse(eff_url_buf[..]);
    let target_host = if url_err == url::ParseError.None { parsed_url.host() } else { "" };
    if target_host.len > 0 && net::is_host_circuit_broken(session.circuit_breaker, target_host, now_ns) {
        let err_cb = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "circuit_breaker", "host circuit broken by Retry-After",
        );
        return http::Response { status_code: rfc::STATUS_SERVICE_UNAVAILABLE, .. }, err_cb;
    }
    net::record_primary_request(session.retry_budget, now_ns);

    var retry_pol, has_retry = find_retry_policy(session.pipeline);
    retry_pol.retry_all_errors = session.retry_all_errors;
    let retry_deadline_ns: i64 = if session.retry_max_time_ms > 0 {
        goose_core::add_sat_i64(now_ns, goose_core::mul_sat_i64(session.retry_max_time_ms, 1000000))
    } else {
        0
    };
    let max_retries_clamped = clamp(if has_retry { retry_pol.max_retries as i64 } else { 0 }, 0, 1000000);
    let max_attempts = max(max_retries_clamped, 3) + 1;
    var rng = goose_core::WyRand { state: (start_us as u64) ^ 0x9E3779B97F4A7C15 };
    var final_req = copy(req);
    defer zeroize_secret_request_bufs(final_req, req.is_secret_body);
    var final_resp = http::Response { .. };
    var final_err = http::Error { .. };
    let loop_ctx = RetryLoopCtx {
        eff_url:           eff_url_buf[..],
        target_host:       target_host,
        deadline_ns:       deadline_ns,
        retry_deadline_ns: retry_deadline_ns,
        max_attempts:      max_attempts,
        retry_pol:         retry_pol,
        has_retry:         has_retry,
    };
    run_retry_attempt_loop(
        session, req, loop_ctx, rng, out_arena, final_req, final_resp, final_err,
    );

    let total_dur_us = goose_core::sub_sat_i64(effective_clock_us(session), start_us);
    session.last_total_us = total_dur_us;
    client_internal::apply_app_interceptors_response(session.pipeline, final_req, final_resp, final_err, total_dur_us);
    client_internal::record_client_har_telemetry(session, final_req, final_resp, total_dur_us, start_us);
    return final_resp, final_err;
}

// Executes an HTTP request through application interceptors, retry budgets, circuit breakers,
// and the composable L7 client stage pipeline.
fn execute_request(session: Client&, req: const http::Request&) -> http::Response, http::Error {
    var scratch_arena = http::OverflowArena { .. };
    return execute_request_with_arena(session, req, scratch_arena);
}
