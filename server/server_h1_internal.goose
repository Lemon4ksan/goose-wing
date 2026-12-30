// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/1.1 wire turn execution, policy helpers, and pipelined parse failure recovery.
// ============================================================================
// Internal HTTP/1.1 Wire Turn Execution (server/server_h1_internal.goose)
// ----------------------------------------------------------------------------
//   policy & timeout resolution -> SNI/TRACE/WS/Expect-100 checks
//     -> execute_single_h1_wire_turn / dispatch_pipelined_request
//     -> parse failure errors & Connection: close handling
//
// Usage:
//   let pol = server_internal::resolve_server_header_policy(srv);
//   let closed = server_internal::check_and_apply_connection_close(req, res);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import rfc.h2;
import rfc.ws;
import http.headers;
import http.headers.chunked;
import http.request;
import http.response;
import http.compression_dict;
import http2.framing;
import net.tcp;
import net.proxy_protocol;
import net.accel;
import tls.session;
import tls.backend;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.topic_tree;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .pipeline;
import .pipeline_internal;
import .prof_hooks;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import .internal;
import .h1_codec;
import .h1_codec_internal;
import .h1_serialize_internal;
import .cork;
import .stream_consumer;
import .sni;
import .server;
import .reactor;
import .reactor_async_internal;
import .reactor_conn_internal;
import .reactor_io_internal;
import .reactor_accel_internal;
import .server_transport_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace server_prof = wing_server_prof;
namespace wire = wing_wire;

inline fn resolve_server_header_policy(server: const server::HttpServer&) -> server::ServerHeaderPolicy {
    if server.omit_server_header && server.omit_date_header {
        return server::ServerHeaderPolicy.OmitBoth;
    }
    if server.omit_server_header {
        return server::ServerHeaderPolicy.OmitServer;
    }
    if server.omit_date_header {
        return server::ServerHeaderPolicy.OmitDate;
    }
    return server::ServerHeaderPolicy.Standard;
}

inline fn resolve_accept_conn_limit(server: const server::HttpServer&, explicit_max: i64) -> i64 {
    if explicit_max > 0 { return explicit_max; }
    return if server.max_connections > 0 { server.max_connections } else { 0 };
}

inline fn resolve_server_recv_timeout_ms(server: const server::HttpServer&, has_buffered: bool) -> u32 {
    let ms = if has_buffered { server.read_body_timeout_ms } else { server.read_header_timeout_ms };
    return if ms > 0 { ms } else { 5000 };
}

fn try_reject_sni_host_mismatch<B>(
    server:    server::HttpServer&,
    tls_sni:   const u8[:],
    req:       const http::Request&,
    wire_out:  B&,
    transport: H1TransportSecurity = H1TransportSecurity.Plaintext,
) -> bool, bool {
    let conflict = if tls_sni.len > 0 {
        h2_stream_conflicts_with_sni(tls_sni, "", req.headers)
    } else if transport == H1TransportSecurity.Tls && server::sni_registry_count(server.sni_registry) > 0 {
        let norm_h = strip_authority_port_and_dot(http::find_header(req.headers, rfc::HEADER_HOST));
        let _, has_vhost = server::resolve_sni_registry(server.sni_registry, norm_h);
        has_vhost
    } else {
        false
    };
    guard conflict else { return false, true; }
    let ok_ser = try_serialize_empty_close_response(
        rfc::STATUS_MISDIRECTED_REQUEST, server.server_name[..], wire_out, 0, resolve_server_header_policy(server),
    );
    if ok_ser {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    return true, ok_ser;
}

fn try_reject_disallowed_trace<B>(
    server:   server::HttpServer&,
    method:   const u8[:],
    wire_out: B&,
) -> bool, bool {
    guard !server.allow_trace && method == "TRACE" else { return false, true; }
    let ok_ser = try_serialize_empty_close_response(
        rfc::STATUS_METHOD_NOT_ALLOWED, server.server_name[..], wire_out, 0, resolve_server_header_policy(server),
    );
    if ok_ser {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    return true, ok_ser;
}

inline fn emit_h1_parse_status_error<B>(
    server:   const server::HttpServer&,
    status:   server::H1WireParseStatus,
    wire_out: B&,
) {
    let policy = resolve_server_header_policy(server);
    match status {
        HeadersTooLarge => { server::serialize_headers_too_large_error(server.server_name[..], wire_out, policy); },
        ContentTooLarge => { server::serialize_content_too_large_error(server.server_name[..], wire_out, policy); },
        _ => { server::serialize_bad_request_error(server.server_name[..], wire_out, policy); },
    };
}

inline fn is_http1_ingress_ready_or_over_limit(
    server:          const server::HttpServer&,
    in_buf:          const u8[:],
    hdr_scan_cursor: i64&,
) -> bool {
    let pre = inspect_h1_wire_header_limit(in_buf, server.max_header_bytes);
    if pre == server::H1WireParseStatus.HeadersTooLarge || pre == server::H1WireParseStatus.BadRequest {
        return true;
    }
    if pre == server::H1WireParseStatus.Ok && server.max_body_bytes >= 0
        && server.max_body_bytes < server::MAX_SERVER_BODY_LIMIT {
        let hdr_end = goose_core::fast_find_crlfcrlf(in_buf);
        let eff_hdr = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
        let probe = scan_h1_framing_probe(in_buf, hdr_end, eff_hdr);
        if probe.ok && probe.has_cl && probe.parsed_cl > server.max_body_bytes {
            return true;
        }
    }
    return server::has_ready_http1_request(in_buf, hdr_scan_cursor);
}

fn strip_required_proxy_preface<B>(
    server:       const server::HttpServer&,
    wire_in:      const u8[:],
    effective_ip: u8[..64]&,
    wire_out:     B&,
) -> const u8[:], bool {
    var proxy_hdr = net::ProxyHeader { .. };
    let policy = resolve_server_header_policy(server);
    guard net::detect_proxy_protocol(wire_in) != net::ProxyProtocolVersion.None else {
        // uWS #1927 / HAProxy spec: When PROXY protocol is required, connections
        // without a valid PROXY preface MUST NOT fall through to plain HTTP.
        server::serialize_bad_request_error(server.server_name[..], wire_out, policy);
        return wire_in, false;
    }
    let stripped, has_proxy = net::detect_and_strip_proxy_header(wire_in, proxy_hdr);
    guard has_proxy else {
        server::serialize_bad_request_error(server.server_name[..], wire_out, policy);
        return wire_in, false;
    }
    if proxy_hdr.src_ip_str.len > 0 {
        let _ = effective_ip.try_set(proxy_hdr.src_ip_str[..]);
    }
    return stripped, true;
}

fn headers_have_conn_token(headers: const http::HeaderMap&, token: const u8[:]) -> bool {
    for &entry in headers.entries {
        if http::entry_name(headers, entry).eq_ascii_fold("connection") {
            if http::header_has_token(http::entry_value(headers, entry), token) {
                return true;
            }
        }
    }
    return false;
}

// Checks whether request or response demands connection closure (RFC 9112 §9.3 & NGINX proxy_pass harmony).
// Applies "Connection: close" to response headers if close is requested or for HTTP/1.0 without keep-alive.
fn check_and_apply_connection_close(req: const http::Request&, res: http::Response&) -> bool {
    if res.status_code == rfc::STATUS_SWITCHING_PROTOCOLS { return true; }
    var res_mask = res.presence_mask;
    if res_mask == 0 && res.headers.entries.len > 0 {
        res_mask = detect_response_presence_mask(res.headers);
        res.presence_mask = res_mask;
    }
    let has_res_conn = (res_mask & http::RES_PRESENCE_CONNECTION) != 0;
    let has_res_te = (res_mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0;
    // Defense(h1-te-close-delim): Closes pipelined connection when non-chunked Transfer-Encoding
    // forces close-delimited framing (RFC 9112 Section 6.3).
    if has_res_te && !rfc::is_empty_body_status(res.status_code) &&
        !response_has_chunked_te(res) && !has_res_conn {
        http::set_header(res, "Connection", "close");
        return true;
    }
    let has_req_conn = if req.presence_mask != 0 {
        (req.presence_mask & http::HDR_PRESENCE_CONNECTION) != 0
    } else {
        req.headers.entries.len > 0 && http::has_header(req, "connection")
    };
    let has_conn_hdr = has_req_conn || has_res_conn;
    if !has_conn_hdr && !req.is_http10 && (req.method.len == 0 || req.method[0] != 'C') {
        return false;
    }
    let wants_close = req.method[..] == "CONNECT" ||
        (has_req_conn && headers_have_conn_token(req.headers, "close")) ||
        (req.is_http10 && !(has_req_conn && headers_have_conn_token(req.headers, "keep-alive"))) ||
        (has_res_conn && headers_have_conn_token(res.headers, "close"));
    if wants_close {
        http::set_header(res, "Connection", "close");
        return true;
    }
    return false;
}

inline fn apply_shutdown_connection_close(server: server::HttpServer&, res: http::Response&) {
    let stop_now = !server.is_running || (server.honor_shutdown_flag && net::shutdown_requested());
    guard stop_now else { return; }
    server.is_running = false;
    if res.status_code != rfc::STATUS_SWITCHING_PROTOCOLS {
        http::set_header(res, "Connection", "close");
    }
}

inline fn reset_server_request_fixed(req: http::Request&) {
    req.method.clear();
    req.url.clear();
    req.trailers.clear();
    req.query_params.clear();
    req.is_http10 = false;
    req.is_https = false;
}

fn try_prepare_fixed_turn_req(
    server:        const server::HttpServer&,
    raw_stream:    const u8[:],
    req:           http::Request&,
    require_exact: bool,
) -> bool {
    reset_server_request_fixed(req);
    req.body.clear();
    var presence_tracker = http::HeaderPresenceTracker { .. };
    var body_start_idx: i64 = 0;
    let hdr_cap = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
    guard parse_http1_request_headers_fixed(raw_stream, req, presence_tracker, body_start_idx, hdr_cap) else {
        return false;
    }
    guard body_start_idx >= 0 && body_start_idx <= hdr_cap && body_start_idx <= raw_stream.len else { return false; }

    let has_te = (presence_tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0;
    let has_cl = (presence_tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    let cl_len = if has_cl { presence_tracker.parsed_cl } else { 0 };
    let body_cap = if server.max_body_bytes >= 0 { server.max_body_bytes } else { server::MAX_SERVER_BODY_LIMIT };
    let b_start = body_start_idx;
    let total_consumed = goose_core::add_sat_i64(b_start, cl_len);
    let len_ok = if require_exact { total_consumed == raw_stream.len } else { total_consumed <= raw_stream.len };
    guard !has_te && b_start >= 0 && cl_len >= 0 && cl_len <= body_cap &&
        b_start <= total_consumed && total_consumed <= raw_stream.len && len_ok else {
        return false;
    }
    if cl_len > 0 {
        let _pbf = server_prof::lit_prof_enter("http1.body_framing");
        req.body.append(raw_stream[b_start..total_consumed]);
        server_prof::lit_prof_leave(_pbf);
    }
    return true;
}

fn try_prepare_single_h1_wire_turn(
    server:     const server::HttpServer&,
    raw_stream: const u8[:],
    req:        http::Request&,
) -> bool {
    return try_prepare_fixed_turn_req(server, raw_stream, req, false);
}

// Runs `WsUpgradeAuth` on `<Stage>` prior to emitting `101 Switching Protocols`.
// Serializes the stage's rejection response (`401`/`403`/etc.) and returns `false` if denied.
inline fn serialize_ws_auth_denied<B>(
    server:   server::HttpServer&,
    res:      http::Response&,
    wire_out: B&,
) -> bool {
    res.set_header("Connection", "close");
    let ok_ser = try_serialize_http1_response(
        res, server.server_name[..], wire_out, 0, resolve_server_header_policy(server),
    );
    if ok_ser {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    return ok_ser;
}

fn authorize_ws_upgrade_stage<Stage, B>(
    server:   server::HttpServer&,
    req:      const http::Request&,
    ws_idx:   i32,
    now_ns:   u64,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
) -> bool, bool {
    // CSWSH protection: validate Origin against configured CORS/Origin allowlist before 101.
    let enforce_origin = server.pipeline.cors_policy.allowed_origins.len > 0 ||
        server.pipeline.cors_policy.reject_non_matching_origin;
    if enforce_origin {
        let origin_hdr = req.headers.find_header("Origin").trim_lws();
        if !security::is_origin_allowed(server.pipeline.cors_policy, origin_hdr) {
            reset_server_response_fast(res);
            res.status_code = rfc::STATUS_FORBIDDEN;
            return false, serialize_ws_auth_denied(server, res, wire_out);
        }
    }
    if is_noop_server_stage(stage) { return true, true; }
    reset_server_response_fast(res);
    var sctx = server::ServerStageCtx { handler_id: ws_idx, now_ns: now_ns, .. };
    let verdict = server::on_server_stage(
        stage, wire::ServerHookPhase.WsUpgradeAuth, server.pipeline, req, sctx, res,
    );
    let allowed = match verdict {
        Continue => true,
        ShortCircuit sc => {
            if res.status_code < 400 { res.status_code = sc.status_code as i32; }
            false
        },
        _ => {
            if res.status_code < rfc::STATUS_BAD_REQUEST { res.status_code = rfc::STATUS_FORBIDDEN; }
            false
        },
    };
    if !allowed {
        return false, serialize_ws_auth_denied(server, res, wire_out);
    }
    return true, true;
}

// Rejects malformed WebSocket upgrade requests on registered WS routes with 426 or 400 (RFC 6455 §4.2.1/§4.4).
fn try_reject_invalid_ws_upgrade<B>(
    server:   server::HttpServer&,
    req:      const http::Request&,
    wire_out: B&,
) -> bool, bool {
    guard server.ws_route_count > 0 && server::find_ws_route(server, req.url[..]) >= 0 else {
        return false, true;
    }
    let fail_code = realtime::classify_ws_upgrade_failure(req);
    guard fail_code != 0 else { return false, true; }
    var rej = http::Response { status_code: fail_code, .. };
    if fail_code == rfc::STATUS_UPGRADE_REQUIRED {
        rej.set_header("Sec-WebSocket-Version", rfc::WS_RFC6455_VERSION);
    }
    rej.set_header("Connection", "close");
    let ok_ser = try_serialize_http1_response(
        rej, server.server_name[..], wire_out, 0, resolve_server_header_policy(server),
    );
    if ok_ser {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    return true, ok_ser;
}

// WsUpgradeAttempt reports the outcome of `try_dispatch_h1_ws_upgrade` when checking
// whether an incoming HTTP/1.1 request triggers a WebSocket route upgrade.
enum WsUpgradeAttempt {
    // Request is not a WebSocket upgrade or did not match a registered WS route.
    None,
    // Upgrade succeeded (`101 Switching Protocols` written); `H1WsUpgradeHandoff` valid.
    Upgraded,
    // Upgrade matched a WS route but auth/handshake rejected it (response written).
    Rejected,
    // Upgrade response or rejection response overflowed `wire_out`.
    Overflow,
}

inline fn capture_ws_upgrade_handoff(sess: const realtime::WebSocketSession&) -> H1WsUpgradeHandoff {
    var h = H1WsUpgradeHandoff {
        upgraded:                    true,
        is_client:                   sess.is_client,
        max_payload_length:          sess.max_payload_length,
        max_backpressure:            sess.max_backpressure,
        close_on_backpressure_limit: sess.close_on_backpressure_limit,
        idle_timeout_s:              sess.idle_timeout_s,
        max_lifetime_s:              sess.max_lifetime_s,
        send_pings_automatically:    sess.send_pings_automatically,
        reset_idle_timeout_on_send:  sess.reset_idle_timeout_on_send,
        compress_mode:               sess.compress_mode,
        permessage_deflate:          sess.permessage_deflate,
        server_no_context_takeover:  sess.server_no_context_takeover,
        client_no_context_takeover:  sess.client_no_context_takeover,
        server_max_window_bits:      sess.server_max_window_bits,
        client_max_window_bits:      sess.client_max_window_bits,
        user_tag:                    sess.user_tag,
        ..
    };
    let _ = h.subprotocol.try_set(sess.subprotocol[..]);
    let _ = h.user_data.try_set(sess.user_data[..]);
    return h;
}

fn materialize_ws_session(h: const H1WsUpgradeHandoff&) -> realtime::WebSocketSession {
    var ws = realtime::WebSocketSession {
        is_client:                   h.is_client,
        max_payload_length:          h.max_payload_length,
        max_backpressure:            h.max_backpressure,
        close_on_backpressure_limit: h.close_on_backpressure_limit,
        idle_timeout_s:              h.idle_timeout_s,
        max_lifetime_s:              h.max_lifetime_s,
        send_pings_automatically:    h.send_pings_automatically,
        reset_idle_timeout_on_send:  h.reset_idle_timeout_on_send,
        compress_mode:               h.compress_mode,
        permessage_deflate:          h.permessage_deflate,
        server_no_context_takeover:  h.server_no_context_takeover,
        client_no_context_takeover:  h.client_no_context_takeover,
        server_max_window_bits:      h.server_max_window_bits,
        client_max_window_bits:      h.client_max_window_bits,
        user_tag:                    h.user_tag,
        ..
    };
    let _ = ws.subprotocol.try_set(h.subprotocol[..]);
    let _ = ws.user_data.try_set(h.user_data[..]);
    return ws;
}

fn try_dispatch_h1_ws_upgrade<Stage, B>(
    server:   server::HttpServer&,
    req:      const http::Request&,
    now_ns:   u64,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
) -> WsUpgradeAttempt, H1WsUpgradeHandoff {
    let empty = H1WsUpgradeHandoff { .. };
    guard server.ws_route_count > 0 && (req.presence_mask & http::HDR_PRESENCE_UPGRADE) != 0 else {
        return WsUpgradeAttempt.None, empty;
    }
    guard realtime::is_websocket_upgrade_request(req) else { return WsUpgradeAttempt.None, empty; }
    let ws_idx = server::find_ws_route(server, req.url[..]);
    guard ws_idx >= 0 && ws_idx < server.ws_routes.len else { return WsUpgradeAttempt.None, empty; }
    let allowed, ok_auth = authorize_ws_upgrade_stage(server, req, ws_idx, now_ns, res, wire_out, stage);
    if !allowed {
        return (if ok_auth { WsUpgradeAttempt.Rejected } else { WsUpgradeAttempt.Overflow }), empty;
    }
    let routes = server.ws_routes[..];
    guard ws_idx < routes.len else { return WsUpgradeAttempt.None, empty; }
    let sess, ok_upg = server::complete_ws_upgrade(server, req, routes[ws_idx], wire_out);
    guard ok_upg else { return WsUpgradeAttempt.Overflow, empty; }
    return WsUpgradeAttempt.Upgraded, capture_ws_upgrade_handoff(sess);
}

inline fn try_emit_100_continue_prefix<B>(
    sctx:             const server::ServerStageCtx&,
    res:              const http::Response&,
    already_sent_100: bool,
    wire_out:         B&,
) -> bool {
    guard !already_sent_100 && sctx.emit_100_continue &&
        res.status_code < rfc::STATUS_BAD_REQUEST &&
        res.status_code != rfc::STATUS_SWITCHING_PROTOCOLS else {
        return true;
    }
    return wire_out.try_append("HTTP/1.1 100 Continue\r\n\r\n");
}

// Inspects complete HTTP/1.x headers in `raw` before body arrival for `Expect: 100-continue` (RFC 9110 §10.1.1).
// Returns 1 if `100 Continue` is required, -1 if an invalid `Expect` token requires `417`, or 0 otherwise.
fn inspect_h1_expect_100_prebody(
    raw:              const u8[:],
    hdr_end:          i64,
    max_header_bytes: i64,
) -> i32 {
    let head_end = goose_core::add_sat_i64(hdr_end, 4);
    guard hdr_end >= 0 && head_end >= 0 && head_end <= raw.len else { return 0; }
    let eff_hdr = if max_header_bytes > 0 { max_header_bytes } else { 16384 };
    let probe = scan_h1_framing_probe(raw[..head_end], hdr_end, eff_hdr);
    guard probe.ok else { return 0; }
    if probe.expect_invalid { return -1; }
    return if probe.expect_100 { 1 } else { 0 };
}

fn dispatch_h1_wire_turn_body<Stage, B>(
    server:           server::HttpServer&,
    effective_ip:     const u8[:],
    req:              const http::Request&,
    res:              http::Response&,
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    already_sent_100: bool = false,
) -> server::PipelineOutcome, bool {
    let is_tr, _ = try_reject_disallowed_trace(server, req.method[..], wire_out);
    if is_tr {
        return server::PipelineOutcome.MethodNotAllowed, false;
    }
    let ws_res, _ = try_dispatch_h1_ws_upgrade(server, req, now_ns, res, wire_out, stage);
    if ws_res != WsUpgradeAttempt.None {
        return server::PipelineOutcome.Handled, ws_res == WsUpgradeAttempt.Upgraded;
    }
    let rej_ws, _ = try_reject_invalid_ws_upgrade(server, req, wire_out);
    if rej_ws {
        return server::PipelineOutcome.Handled, false;
    }
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    var future = server_internal::new_inline_handler_future(0);
    var sctx = server::ServerStageCtx { now_ns: now_ns, .. };
    let outcome = if is_noop_server_stage(stage) {
        var noop = wire::NoOpStage {};
        server::execute_server_pipeline_async(
            server.pipeline, server.timer, effective_ip, req, now_ns, res, future, sctx, noop,
        )
    } else {
        server::execute_server_pipeline_async(
            server.pipeline, server.timer, effective_ip, req, now_ns, res, future, sctx, stage,
        )
    };
    check_and_apply_connection_close(req, res);
    apply_shutdown_connection_close(server, res);
    let ok_100 = try_emit_100_continue_prefix(sctx, res, already_sent_100, wire_out);
    let ok_ser = ok_100 && try_serialize_http1_response(
        res,
        server.server_name[..],
        wire_out,
        nanos_to_http_date_sec(now_ns),
        resolve_server_header_policy(server),
    );
    if ok_ser {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    return outcome, ok_ser;
}

fn finish_single_h1_wire_turn<Stage, B>(
    server:       server::HttpServer&,
    effective_ip: const u8[:],
    now_ns:       u64,
    req:          const http::Request&,
    res:          http::Response&,
    wire_out:     B&,
    stage:        Stage&,
) -> server::PipelineOutcome, bool {
    reset_server_response_fast(res);
    return dispatch_h1_wire_turn_body(server, effective_ip, req, res, now_ns, wire_out, stage);
}

fn execute_single_h1_wire_turn<Stage, B>(
    server:       server::HttpServer&,
    effective_ip: const u8[:],
    raw_stream:   const u8[:],
    now_ns:       u64,
    req:          http::Request&,
    res:          http::Response&,
    wire_out:     B&,
    stage:        Stage&,
) -> server::PipelineOutcome, bool {
    server::reset_server_request_fast(req);
    let parse_st, _ = server::parse_http1_wire_request_with_limits(
        raw_stream, req, server.max_header_bytes, server.max_body_bytes,
    );
    guard parse_st == server::H1WireParseStatus.Ok else {
        emit_h1_parse_status_error(server, parse_st, wire_out);
        return server::PipelineOutcome.Handled, false;
    }
    reset_server_response_fast(res);
    return dispatch_h1_wire_turn_body(server, effective_ip, req, res, now_ns, wire_out, stage);
}

// RFC 9110 Section 9.1: Methods - accepts any valid 1..=16 byte `tchar` HTTP method prefix.
fn is_possible_http_method_prefix(stream_in: const u8[:]) -> bool {
    guard stream_in.len > 0 else { return true; }
    var stream = stream_in;
    if stream.len == 1 && stream[0] == '\r' { return true; }
    if stream.len >= 2 && stream[0] == '\r' && stream[1] == '\n' {
        stream = stream[2..];
        guard stream.len > 0 else { return true; }
    }
    for i in stream.len {
        let b = stream[i];
        if b == ' ' {
            return i > 0 && i <= 16;
        }
        guard i < 16 && goose_core::is_tchar(b) else { return false; }
    }
    return stream.len > 0;
}

// Checks if pipelined stream body with Content-Length is incomplete or exceeds payload limits.
fn check_pipelined_content_length<B>(
    stream:      const u8[:],
    hdr_end:     i64,
    cl_str:      const u8[:],
    server_name: const u8[:],
    wire_out:    B&,
    out_keep:    bool&,
) -> bool {
    guard cl_str.len > 0 else { return false; }
    let cl_val, cl_ok = cl_str.trim_lws().parse_i64_dec();
    guard cl_ok && cl_val >= 0 else { return false; }
    if cl_val > server::MAX_SERVER_BODY_LIMIT {
        // RFC 9110 Section 15.5.14: Payload Too Large
        server::serialize_content_too_large_error(server_name, wire_out);
        out_keep = false;
        return true;
    }
    if stream.len < goose_core::add_sat_i64(goose_core::add_sat_i64(hdr_end, 4), cl_val) {
        out_keep = true;
        return true;
    }
    return false;
}

// Scans chunk headers in `chunk_slice` to accumulate total declared payload bytes and detect framing errors.
//
// Example:
//   chunk_slice = "5\r\nhello\r\n0\r\n\r\n"
//   returns: total_sz = 5, err = ChunkedDecodeError.None
fn scan_chunked_cumulative_size(chunk_slice: const u8[:]) -> u64, http::ChunkedDecodeError {
    var cur:      i64 = 0;
    var total_sz: i64 = 0;
    for _ in chunk_slice.len {
        guard cur >= 0 && cur < chunk_slice.len else { break; }
        let chunk_sz, sz_err = http::read_chunk_size_line(chunk_slice, cur);
        guard sz_err == http::ChunkedDecodeError.None else { return total_sz as u64, sz_err; }
        if chunk_sz > (server::MAX_SERVER_BODY_LIMIT as u64) {
            return chunk_sz, http::ChunkedDecodeError.None;
        }
        let sz_i = chunk_sz as i64;
        total_sz += sz_i;
        if total_sz > server::MAX_SERVER_BODY_LIMIT || sz_i == 0 {
            return total_sz as u64, http::ChunkedDecodeError.None;
        }
        let data_end = cur + sz_i;
        let lf_pos = data_end + 1;
        let next_cur = data_end + 2;
        guard cur >= 0 && data_end >= 0 && data_end < chunk_slice.len &&
            lf_pos >= 0 && lf_pos < chunk_slice.len && next_cur <= chunk_slice.len else {
            return total_sz as u64, http::ChunkedDecodeError.UnexpectedEof;
        }
        guard chunk_slice[data_end] == '\r' && chunk_slice[lf_pos] == '\n' else {
            return total_sz as u64, http::ChunkedDecodeError.MalformedChunkEnding;
        }
        cur = next_cur;
    }
    return total_sz as u64, http::ChunkedDecodeError.UnexpectedEof;
}

fn check_pipelined_chunked_head<B>(
    stream:      const u8[:],
    hdr_end:     i64,
    server_name: const u8[:],
    wire_out:    B&,
    out_keep:    bool&,
) -> bool {
    let body_start = goose_core::add_sat_i64(hdr_end, 4);
    guard hdr_end >= 0 && body_start >= 4 && body_start <= stream.len else {
        out_keep = false;
        return false;
    }
    let chunk_slice = stream[body_start..];
    let total_sz, sz_err = scan_chunked_cumulative_size(chunk_slice);
    if total_sz > (server::MAX_SERVER_BODY_LIMIT as u64) {
        server::serialize_content_too_large_error(server_name, wire_out);
        out_keep = false;
        return false;
    }
    if sz_err != http::ChunkedDecodeError.None &&
       sz_err != http::ChunkedDecodeError.UnexpectedEof &&
       sz_err != http::ChunkedDecodeError.EmptyInput {
        server::serialize_bad_request_error(server_name, wire_out);
        out_keep = false;
        return false;
    }
    out_keep = true;
    return true;
}

// PipeStepResult reports whether the HTTP/1.1 connection pipe loop in `server/server.goose`
// should keep draining requests, stop cleanly, or abort with an error.
enum PipeStepResult {
    // Step succeeded; continue draining remaining buffered bytes.
    Continue,
    // Step ended the HTTP loop cleanly (e.g., connection close or upgrade handoff).
    Stop,
    // Fatal parse, framing, or output error; abort connection handling.
    Error,
}

// Strips at most one optional benign CRLF between pipelined requests (RFC 9112 Section 2.2).
//
// Example:
//   stream = "\r\nGET / HTTP/1.1", consumed_crlf = 0
//   returns: "GET / HTTP/1.1", consumed_crlf = 2
inline fn strip_pipelined_crlf(stream: const u8[:], consumed_crlf: i64&) -> const u8[:] {
    if stream.len >= 2 && stream[0] == '\r' && stream[1] == '\n' {
        if stream.len == 2 || (stream[2] != '\r' && stream[2] != '\n') {
            consumed_crlf = goose_core::add_sat_i64(consumed_crlf, 2);
            return stream[2..];
        }
    }
    return stream;
}

fn try_handle_pipelined_websocket_with_stage<Stage, B>(
    server:   server::HttpServer&,
    req:      const http::Request&,
    now_ns:   u64,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
) -> WsUpgradeAttempt, H1WsUpgradeHandoff {
    return try_dispatch_h1_ws_upgrade(server, req, now_ns, res, wire_out, stage);
}

inline fn reset_server_response_fast(res: http::Response&) {
    res.status_code = rfc::STATUS_OK;
    res.presence_mask = 0;
    res.headers.clear();
    if res.trailers.entries.len > 0 || res.trailers.raw_buf.len > 0 {
        res.trailers.clear();
    }
    if res.body.len > 0 {
        res.body.clear();
    }
}

fn dispatch_pipelined_request<Stage, B>(
    server:           server::HttpServer&,
    client_ip:        const u8[:],
    req:              http::Request&,
    res:              http::Response&,
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    tls_sni:          const u8[:]         = "",
    already_sent_100: bool                = false,
    transport:        H1TransportSecurity = H1TransportSecurity.Plaintext,
) -> bool, bool {
    let sni_mismatch, sni_ok = try_reject_sni_host_mismatch(server, tls_sni, req, wire_out, transport);
    if sni_mismatch {
        return true, sni_ok;
    }
    let is_tr, ok_tr = try_reject_disallowed_trace(server, req.method[..], wire_out);
    if is_tr {
        return true, ok_tr;
    }
    reset_server_response_fast(res);
    var future = server_internal::new_inline_handler_future(0);
    var sctx = server::ServerStageCtx { now_ns: now_ns, .. };
    let _ = server::execute_server_pipeline_async(
        server.pipeline, server.timer, client_ip, req, now_ns, res, future, sctx, stage,
    );
    if server.allow_shutdown_route && req.url[..] == "/shutdown" && res.status_code == rfc::STATUS_OK {
        server.is_running = false;
    }

    let wants_close = check_and_apply_connection_close(req, res);
    apply_shutdown_connection_close(server, res);
    guard try_emit_100_continue_prefix(sctx, res, already_sent_100, wire_out) else {
        return true, false;
    }
    let ok_ser = try_serialize_http1_response_with_date(
        res,
        server.server_name[..],
        server.cached_date,
        wire_out,
        nanos_to_http_date_sec(now_ns),
        resolve_server_header_policy(server),
    );
    guard ok_ser else {
        return true, false;
    }
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    return wants_close || !server.is_running, true;
}

inline fn classify_h1_pipe_parse_failure<B>(
    server:   const server::HttpServer&,
    parse_st: server::H1WireParseStatus,
    stream:   const u8[:],
    pipe:     core::PipeBuffer&,
    wire_out: B&,
) -> PipeStepResult {
    pipe.advance_to(0, pipe.readable_len());
    if parse_st == server::H1WireParseStatus.Incomplete && is_possible_http_method_prefix(stream) {
        return PipeStepResult.Stop;
    }
    emit_h1_parse_status_error(server, parse_st, wire_out);
    return PipeStepResult.Error;
}

// Grow-only `u8[>..]` never overflows `try_serialize_http1_response`;
// omitting `.clear()` preserves Goose §5.1 slice aliasing.
inline fn wire_buf_clear_empty(_out: u8[>..]&) {
}

inline fn wire_buf_clear_empty<B>(out: B&) {
    out.clear();
}

// Emits a compact HTTP/1.1 500 response on an empty `wire_out` buffer after serialization overflow.
fn serialize_overflow_error_if_empty<B>(server: const server::HttpServer&, wire_out: B&) {
    wire_buf_clear_empty(wire_out);
    var err_res = http::Response { status_code: rfc::STATUS_INTERNAL_SERVER_ERROR, .. };
    http::respond_problem(
        err_res, rfc::STATUS_INTERNAL_SERVER_ERROR, "Internal Server Error", "Response exceeds output buffer capacity",
    );
    http::set_header(err_res, "Connection", "close");
    let _ = try_serialize_http1_response(
        err_res, server.server_name[..], wire_out, 0, resolve_server_header_policy(server),
    );
}

inline fn finish_pipe_ws_attempt<B>(
    server:        const server::HttpServer&,
    pipe:          core::PipeBuffer&,
    consumed:      i64,
    ws_att:        WsUpgradeAttempt,
    total_handled: i64&,
    wire_out:      B&,
) -> PipeStepResult {
    pipe.advance_to(consumed, consumed);
    // Defense(ws-upgrade-pipeline): Preserves trailing pipelined WebSocket frames on successful Upgrade.
    if ws_att != WsUpgradeAttempt.Upgraded {
        pipe.advance_to(pipe.readable_len(), pipe.readable_len());
    }
    if ws_att == WsUpgradeAttempt.Overflow {
        if total_handled == 0 {
            serialize_overflow_error_if_empty(server, wire_out);
        }
        return PipeStepResult.Error;
    }
    total_handled = goose_core::add_sat_i64(total_handled, 1);
    return PipeStepResult.Stop;
}

fn dispatch_parsed_pipe_step<Stage, B>(
    server:        server::HttpServer&,
    client_ip:     const u8[:],
    pipe:          core::PipeBuffer&,
    consumed:      i64,
    req:           http::Request&,
    res:           http::Response&,
    now_ns:        u64,
    total_handled: i64&,
    wire_out:      B&,
    stage:         Stage&,
    tls_sni:       const u8[:],
    transport:     H1TransportSecurity,
) -> PipeStepResult, H1WsUpgradeHandoff {
    let empty_ws = H1WsUpgradeHandoff { .. };
    let sni_mismatch, sni_ok = try_reject_sni_host_mismatch(server, tls_sni, req, wire_out, transport);
    if sni_mismatch {
        pipe.advance_to(consumed, consumed);
        pipe.advance_to(pipe.readable_len(), pipe.readable_len());
        guard sni_ok else {
            if total_handled == 0 {
                serialize_overflow_error_if_empty(server, wire_out);
            }
            return PipeStepResult.Error, empty_ws;
        }
        total_handled = goose_core::add_sat_i64(total_handled, 1);
        return PipeStepResult.Stop, empty_ws;
    }

    let ws_att, ws_h = try_handle_pipelined_websocket_with_stage(server, req, now_ns, res, wire_out, stage);
    if ws_att != WsUpgradeAttempt.None {
        return finish_pipe_ws_attempt(server, pipe, consumed, ws_att, total_handled, wire_out), ws_h;
    }

    let wants_close, ok_ser = dispatch_pipelined_request(
        server, client_ip, req, res, now_ns, wire_out, stage, tls_sni, false, transport,
    );
    guard ok_ser else {
        pipe.advance_to(consumed, consumed);
        pipe.advance_to(pipe.readable_len(), pipe.readable_len());
        if total_handled == 0 {
            serialize_overflow_error_if_empty(server, wire_out);
        }
        return PipeStepResult.Error, empty_ws;
    }
    total_handled = goose_core::add_sat_i64(total_handled, 1);
    pipe.advance_to(consumed, consumed);

    if req.method[..] == "CONNECT" || wants_close {
        pipe.advance_to(pipe.readable_len(), pipe.readable_len());
        return PipeStepResult.Stop, empty_ws;
    }
    return PipeStepResult.Continue, empty_ws;
}

fn process_pipelined_pipe_step<Stage, B>(
    server:        server::HttpServer&,
    client_ip:     const u8[:],
    pipe:          core::PipeBuffer&,
    req:           http::Request&,
    res:           http::Response&,
    now_ns:        u64,
    total_handled: i64&,
    wire_out:      B&,
    stage:         Stage&,
    tls_sni:       const u8[:]         = "",
    transport:     H1TransportSecurity = H1TransportSecurity.Plaintext,
) -> PipeStepResult {
    let stream = pipe.readable_slice();
    server::reset_server_request_fast(req);
    req.is_https = transport == H1TransportSecurity.Tls;
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        stream, req, server.max_header_bytes, server.max_body_bytes,
    );
    if parse_st != server::H1WireParseStatus.Ok || consumed <= 0 {
        return classify_h1_pipe_parse_failure(server, parse_st, stream, pipe, wire_out);
    }
    let step_res, _ = dispatch_parsed_pipe_step(
        server, client_ip, pipe, consumed, req, res, now_ns, total_handled, wire_out, stage,
        tls_sni, transport,
    );
    return step_res;
}

inline fn refresh_http_server_date(server: server::HttpServer&, now_sec: i64) {
    update_server_cached_date(server.cached_date, now_sec, server.server_name[..]);
}

// Converts monotonic nanoseconds to seconds for HTTP Date header caching.
inline fn nanos_to_http_date_sec(now_ns: u64) -> i64 {
    return div_euclid(now_ns, 1000000000) as i64;
}

// Handles incomplete pipelined HTTP stream or syntax errors.
// Defense(h1-chunked-ready-and-hdr-cap): Bounds hdr_end + 4 <= 8192 via add_sat_i64; removing
// aborts or misclassifies >8 KB partial bodies.
fn handle_pipelined_parse_failure<B>(
    server_name:     const u8[:],
    stream:          const u8[:],
    req:             const http::Request&,
    wire_out:        B&,
    out_keep_stream: bool&,
) -> bool {
    let hdr_end = goose_core::fast_find_crlfcrlf(stream);
    let is_valid_prefix = is_possible_http_method_prefix(stream);

    if hdr_end >= 0 && goose_core::add_sat_i64(hdr_end, 4) <= 8192 && is_valid_prefix && req.headers.entries.len > 0 {
        let has_te = http::has_header(req, "transfer-encoding");
        let has_cl = http::has_header(req, "content-length");
        // If both TE and CL are present, reject immediately as smuggling attempt (RFC 9112 §6.1, §6.3)
        if has_te && has_cl {
            server::serialize_bad_request_error(server_name, wire_out);
            out_keep_stream = false;
            return false;
        }

        // Headers are complete; check if Content-Length body is still incomplete
        let cl_str = req.header("content-length");
        var cl_handled_keep = false;
        if has_cl {
            let cl_done = check_pipelined_content_length(
                stream,
                hdr_end,
                cl_str,
                server_name,
                wire_out,
                cl_handled_keep,
            );
            if cl_done {
                out_keep_stream = cl_handled_keep;
                return cl_handled_keep;
            }
        }
        let te_str = req.header("transfer-encoding");
        if has_te && validate_decodeable_chunked_te(te_str) {
            return check_pipelined_chunked_head(
                stream,
                hdr_end,
                server_name,
                wire_out,
                out_keep_stream,
            );
        }
    }

    if hdr_end >= 0 || stream.len > 8192 || !is_valid_prefix {
        // Complete headers but invalid syntax, or header overflow > 8192,
        // or trailing unparseable poison bytes: 400 Bad Request
        server::serialize_bad_request_error(server_name, wire_out);
        out_keep_stream = false;
        return false;
    }
    // Legitimate incomplete request across packet boundary: return so caller preserves stream in leftover
    out_keep_stream = true;
    return true;
}
