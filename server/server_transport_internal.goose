// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal WebSocket upgrade, TLS backend/loop, HTTP/2 session loop, and page-ring/pipe accept loops.
// ============================================================================
// Internal WS/TLS/H2 Transport & Accept Loops (server/server_transport_internal.goose)
// ----------------------------------------------------------------------------
//   WS upgrade + compression | TLS backend config + SNI accept handshake
//   H2 preface/pipe ingress | serve_page_ring_loop | serve_pipe_loop
//
// Usage:
//   let ok = server_internal::is_valid_alpn_wire(alpn_wire);
//   server_internal::configure_accepted_tcp_conn(conn_fd, srv);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
import tls.pem;
import tls.server_handshake;
import tls.backend;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.internal;
import realtime.ws_pmd_internal;
import realtime.topic_tree;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .pipeline;
import .pipeline_internal;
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
import .server_h1_internal;
import .server_fast_l0_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

const WS_UPGRADE_PREFIX: const u8[:] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ";

const WS_SUBPROTO_PREFIX: const u8[:] = "Sec-WebSocket-Protocol: ";

const WS_PERMESSAGE_DEFLATE_HDR: const u8[:] = "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n";

const WS_HDR_CRLF: const u8[:] = "\r\n";

fn serialize_and_init_ws_upgrade<B>(
    route_behavior: const realtime::WsBehavior&,
    pending:        realtime::WsPendingUpgrade&,
    subproto:       const u8[:],
    out_wire:       B&,
) -> realtime::WebSocketSession, bool {
    var session = realtime::new_websocket_session(false);
    guard subproto.len <= session.subprotocol.cap && pending.user_data.len <= session.user_data.cap else {
        return realtime::WebSocketSession { .. }, false;
    }

    var accept_key: u8[..64] = [];
    realtime::compute_websocket_accept(pending.client_key[..], accept_key);

    let prev_out_len = out_wire.len;
    out_wire.append(WS_UPGRADE_PREFIX);
    out_wire.append(accept_key[..]);
    out_wire.append(WS_HDR_CRLF);
    var expected_add = goose_core::add_sat_i64(
        WS_UPGRADE_PREFIX.len,
        goose_core::add_sat_i64(accept_key.len, WS_HDR_CRLF.len),
    );

    if subproto.len > 0 {
        out_wire.append(WS_SUBPROTO_PREFIX);
        out_wire.append(subproto);
        out_wire.append(WS_HDR_CRLF);
        let sub_add = goose_core::add_sat_i64(
            WS_SUBPROTO_PREFIX.len,
            goose_core::add_sat_i64(subproto.len, WS_HDR_CRLF.len),
        );
        expected_add = goose_core::add_sat_i64(expected_add, sub_add);
    }

    let compress_active = route_behavior.compression != realtime::WS_COMPRESS_DISABLED
        && pending.extensions[..].contains_fold("permessage-deflate");
    if compress_active {
        out_wire.append(WS_PERMESSAGE_DEFLATE_HDR);
        expected_add = goose_core::add_sat_i64(expected_add, WS_PERMESSAGE_DEFLATE_HDR.len);
    }

    out_wire.append(WS_HDR_CRLF);
    expected_add = goose_core::add_sat_i64(expected_add, WS_HDR_CRLF.len);
    guard out_wire.len == goose_core::add_sat_i64(prev_out_len, expected_add) else {
        return realtime::WebSocketSession { .. }, false;
    }

    apply_ws_behavior_limits(session, route_behavior);
    session.compress_mode = route_behavior.compression;
    session.permessage_deflate = compress_active;

    if subproto.len > 0 {
        session.subprotocol.append(subproto);
    }
    session.user_tag = pending.user_tag;
    if pending.user_data.len > 0 {
        session.user_data.append(pending.user_data[..]);
    }

    pending.in_use = false;
    return session, true;
}

fn populate_server_tls_backend_config(
    srv:       const server::HttpServer&,
    alpn_wire: const u8[:],
    bcfg:      tls::TlsBackendConfig&,
) -> bool, tls::TlsBackendStatus {
    guard bcfg.cert_pem_file.try_set(srv.tls_cert_pem_file[..]) &&
        bcfg.key_pem_file.try_set(srv.tls_key_pem_file[..]) else {
        return false, tls::TlsBackendStatus.Error;
    }
    let eff_auth = tls::effective_client_auth_mode(srv.tls_client_auth_mode, srv.tls_require_client_cert);
    bcfg.client_auth_mode = eff_auth;
    bcfg.require_client_cert = eff_auth == tls::TlsClientAuthMode.Required;
    if eff_auth != tls::TlsClientAuthMode.None {
        guard srv.tls_ca_file.len > 0 && bcfg.ca_file.try_set(srv.tls_ca_file[..]) else {
            return false, tls::TlsBackendStatus.VerifyError;
        }
    }
    if srv.tls_keylog_file.len > 0 {
        guard bcfg.keylog_file.try_set(srv.tls_keylog_file[..]) else {
            return false, tls::TlsBackendStatus.Error;
        }
    }
    if alpn_wire.len > 0 {
        guard bcfg.alpn_wire.try_set(alpn_wire) else { return false, tls::TlsBackendStatus.Error; }
    } else if srv.tls_alpn_wire.len > 0 {
        guard bcfg.alpn_wire.try_set(srv.tls_alpn_wire[..]) else { return false, tls::TlsBackendStatus.Error; }
    } else {
        let def_alpn: u8[12] = [2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        let _ = bcfg.alpn_wire.try_set(def_alpn[..]);
    }
    return true, tls::TlsBackendStatus.Ok;
}

// Emits the initial HTTP/2 server SETTINGS frame reflecting `server.max_h2_concurrent_streams`
// and `server.max_header_bytes`, returning `(24, true)` if the client preface was consumed,
// `(0, true)` if already handled / not a preface, or `(0, false)` if `out_wire` lacks space.
fn prepare_h2_server_preface<B>(
    sess:       H2ServerSession&,
    server:     const server::HttpServer&,
    raw_stream: const u8[:],
    out_wire:   B&,
) -> i64, bool {
    let req_streams = if server.max_h2_concurrent_streams > 0 {
        server.max_h2_concurrent_streams
    } else {
        16
    };
    let max_streams = min(req_streams, sess.stream_slots.cap as u32);
    sess.conn.max_concurrent_streams = max_streams;
    if server.max_header_bytes > 0 {
        sess.conn.max_header_list_size = min(server.max_header_bytes, 0x7FFFFFFF) as u32;
    }
    if server.omit_server_header {
        sess.server_name.clear();
    }
    guard !sess.preface_handled && server::is_h2_client_preface(raw_stream) else {
        return 0, true;
    }
    guard wire_out_has_space(out_wire, 33) else { return 0, false; }
    sess.preface_handled = true;
    let hdr = http2::FrameHeader {
        length:     24,
        frame_type: rfc::H2_FRAME_SETTINGS,
        flags:      0,
        stream_id:  0,
    };
    http2::encode_frame_header_to(hdr, out_wire);
    out_wire.append_u16_be(rfc::H2_SETTING_MAX_CONCURRENT_STREAMS);
    out_wire.append_u32_be(max_streams);
    out_wire.append_u16_be(rfc::H2_SETTING_INITIAL_WINDOW_SIZE);
    out_wire.append_u32_be(H2_SERVER_INITIAL_STREAM_WINDOW);
    out_wire.append_u16_be(rfc::H2_SETTING_MAX_FRAME_SIZE);
    out_wire.append_u32_be(16384);
    out_wire.append_u16_be(rfc::H2_SETTING_ENABLE_CONNECT_PROTO);
    out_wire.append_u32_be(1);
    sess.server_settings_sent = true;
    sess.pending_settings_ack = true;
    return 24, true;
}

inline fn is_valid_alpn_wire(alpn_wire: const u8[:]) -> bool {
    var rem = alpn_wire;
    while rem.len > 0 {
        let plen = rem[0] as i64;
        guard plen > 0 && plen < rem.len else { return false; }
        rem = rem[1 + plen..];
    }
    return true;
}

fn handle_h2_pipe_ingress<Stage, B>(
    server:     server::HttpServer&,
    client_ip:  const u8[:],
    pipe:       core::PipeBuffer&,
    h2_sess:    server_internal::H2ServerSession&,
    now_ns:     u64,
    unread_len: i64,
    wire_out:   B&,
    stage:      Stage&,
) -> i64, bool {
    let stream = pipe.readable_slice();
    let pref_len, pref_ok = prepare_h2_server_preface(h2_sess, server, stream, wire_out);
    guard pref_ok && pref_len >= 0 && pref_len <= stream.len else { return 0, false; }
    let consumed_body, ok_h2 = server_internal::handle_h2_server_ingress(
        h2_sess, server.pipeline, server.timer, client_ip, stream[pref_len..],
        div_euclid(now_ns, 1000000), wire_out, stage,
    );
    let consumed_h2 = goose_core::add_sat_i64(pref_len, consumed_body);
    if ok_h2 {
        // Defense(h2-partial-no-spin): Returns handled=0 when no bytes were consumed or emitted so loops wait in recv.
        let prev_out = wire_out.len;
        if consumed_h2 > 0 {
            pipe.advance_to(consumed_h2, consumed_h2);
            server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
            return 1, true;
        }
        return if prev_out > 0 { 1 } else { 0 }, true;
    }
    pipe.advance_to(consumed_h2, unread_len);
    return 0, false;
}

inline fn step_h2_server_session_buf_sess<Stage, InBuf, OutBuf>(
    conn_fd:  i64,
    server:   server::HttpServer&,
    h2_sess:  H2ServerSession&,
    peer_ip:  const u8[:],
    h2_in:    InBuf&,
    now_ns:   u64,
    out_wire: OutBuf&,
    stage:    Stage&,
) -> bool {
    out_wire.clear();
    let pref_len, pref_ok = prepare_h2_server_preface(h2_sess, server, h2_in[..], out_wire);
    guard pref_ok && pref_len >= 0 && pref_len <= h2_in.len else { return false; }
    let consumed_body, ok = server_internal::handle_h2_server_ingress(
        h2_sess,
        server.pipeline,
        server.timer,
        peer_ip,
        h2_in[pref_len..],
        div_euclid(now_ns, 1000000),
        out_wire,
        stage,
    );
    let consumed = goose_core::add_sat_i64(pref_len, consumed_body);
    if out_wire.len > 0 {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
    }
    guard ok else { return false; }
    if consumed > 0 {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
        h2_in.compact_wire_buffer(consumed);
    }
    return true;
}

fn run_h2_session_loop<Stage, InBuf>(
    server:          server::HttpServer&,
    conn_fd:         i64,
    h2_sess:         H2ServerSession&,
    peer_ip:         const u8[:],
    h2_in:           InBuf&,
    stage:           Stage&,
    recv_timeout_ms: u32 = 500,
) -> bool {
    var out_wire:   u8[>..]    = [];
    var chunk:      u8[..4096] = [];
    var idle_ticks: i64        = 0;
    loop {
        let now_ns = core::monotonic_now().as_nanos();
        guard step_h2_server_session_buf_sess(conn_fd, server, h2_sess, peer_ip, h2_in, now_ns, out_wire, stage) else {
            chunk.clear();
            let _ = net::tcp_recv(conn_fd, chunk, 4096, 10);
            return false;
        }
        chunk.clear();
        let recvd = net::tcp_recv(conn_fd, chunk, 4096, recv_timeout_ms);
        if recvd == -2 {
            idle_ticks += 1;
            guard idle_ticks < 2 else { break; }
            continue;
        }
        guard server::try_append_recv_chunk(recvd, chunk, h2_in) else { break; }
        idle_ticks = 0;
    }
    return true;
}

// Runs a persistent HTTP/2 server session loop over `conn_fd` using caller-supplied `h2_in` buffer (RFC 9113).
fn serve_h2_connection_buf<InBuf>(
    server:          server::HttpServer&,
    conn_fd:         i64,
    h2_in:           InBuf&,
    recv_timeout_ms: u32 = 500,
) -> bool {
    guard conn_fd > 0 else { return false; }
    let init_ms = div_euclid(core::monotonic_now().as_nanos(), 1000000);
    var h2_sess = server_internal::new_h2_server_session(server.server_name[..], init_ms);
    defer server_internal::cleanup_h2_server_session(h2_sess, server.pipeline);
    let max_streams = if server.max_h2_concurrent_streams > 0 { server.max_h2_concurrent_streams } else { 100 };
    h2_sess.conn.max_concurrent_streams = min(max_streams, h2_sess.stream_slots.cap as u32);

    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(conn_fd, peer_ip);
    var noop = wire::NoOpStage {};
    return run_h2_session_loop(server, conn_fd, h2_sess, peer_ip[..], h2_in, noop, recv_timeout_ms);
}

fn apply_ws_behavior_limits(
    session:  realtime::WebSocketSession&,
    behavior: const realtime::WsBehavior&,
) {
    session.max_payload_length = behavior.max_payload_length;
    session.max_backpressure = behavior.max_backpressure;
    session.close_on_backpressure_limit = behavior.close_on_backpressure_limit;
    session.idle_timeout_s = behavior.idle_timeout_s;
    session.max_lifetime_s = behavior.max_lifetime_s;
    session.send_pings_automatically = behavior.send_pings_automatically;
    session.reset_idle_timeout_on_send = behavior.reset_idle_timeout_on_send;
}

inline fn ws_shutdown_drain_without_close(conn_fd: i64) {
    let _ = net::tcp_shutdown(conn_fd, net::SHUT_WR);
    var drain_buf: u8[..4096] = [];
    for _ in 10 {
        drain_buf.clear();
        let dn = net::tcp_recv(conn_fd, drain_buf, 4096, 20);
        if dn <= 0 {
            break;
        }
    }
}

fn drain_ws_frames_owned_fd<Stage, FragBuf, OutBuf>(
    conn_fd:  i64,
    ws:       realtime::WebSocketSession&,
    stage:    Stage&,
    in_slice: u8[:],
    frag_buf: FragBuf&,
    pmd:      realtime_internal::WsPmdSessionState&,
    out_wire: OutBuf&,
) -> i64 {
    var cursor: i64        = 0;
    var reply:  u8[..1024] = [];
    let max_pay_i64 = min(ws.max_payload_length, 0x7FFFFFFFFFFFFFFF) as i64;
    let cap_buf = realtime_internal::ws_buf_cap(frag_buf);
    let eff_frag_cap = if max_pay_i64 > 0 { min(cap_buf, max_pay_i64) } else { cap_buf };
    let in_len = in_slice.len;
    while !ws.is_closed {
        guard cursor >= 0 && cursor <= in_len - 2 && cursor <= in_slice.len else { break; }
        reply.clear();
        let consumed, handled, view = realtime_internal::consume_frame_view_into(
            ws, in_slice[cursor..], frag_buf, eff_frag_cap, reply,
        );
        if !handled || consumed <= 0 || consumed > in_len - cursor {
            break;
        }
        cursor += consumed;
        let tr = realtime_internal::transport_from_fd(conn_fd);
        if !realtime_internal::flush_ws_transport(tr, reply[..]) {
            ws.is_closed = true;
        }
        if !ws.is_closed && realtime_internal::is_ws_data_message(view) {
            realtime_internal::dispatch_ws_data_turn(tr, ws, stage, view, pmd, out_wire, reply);
            out_wire.clear();
        }
        if ws.is_closed {
            ws_shutdown_drain_without_close(conn_fd);
            break;
        }
    }
    return cursor;
}

inline fn close_ws_owned_fd_timeout<OutBuf>(
    conn_fd:     i64,
    ws:          realtime::WebSocketSession&,
    reason:      const u8[:],
    close_reply: OutBuf&,
) {
    close_reply.clear();
    realtime::close(ws, rfc::WS_STATUS_NORMAL, reason, close_reply);
    ws.is_closed = true;
    if close_reply.len > 0 {
        let _ = net::tcp_send(conn_fd, close_reply[..]);
    }
    ws_shutdown_drain_without_close(conn_fd);
}

fn step_ws_owned_fd_timers<OutBuf>(
    conn_fd:     i64,
    ws:          realtime::WebSocketSession&,
    timers:      realtime::WsSessionTimerState&,
    close_reply: OutBuf&,
) -> bool {
    let now_ns = core::monotonic_now().as_nanos();
    let prior_life_ns = goose_core::mul_sat_u64(ws.elapsed_lifetime_s, 1000000000);
    let life_elapsed = goose_core::add_sat_u64(prior_life_ns, goose_core::sub_sat_u64(now_ns, timers.start_ns));
    let max_life_ns = goose_core::mul_sat_u64(ws.max_lifetime_s, 1000000000);
    if max_life_ns > 0 && life_elapsed >= max_life_ns {
        close_ws_owned_fd_timeout(conn_fd, ws, "Max lifetime reached", close_reply);
        return false;
    }
    let now_ms = now_ns / 1000000;
    if ws.close_sent_ms > 0 && realtime::is_close_handshake_expired(ws, now_ms) {
        ws.is_closed = true;
        ws_shutdown_drain_without_close(conn_fd);
        return false;
    }
    let idle_ns = goose_core::mul_sat_u64(ws.idle_timeout_s, 1000000000);
    guard idle_ns > 0 else { return true; }
    let idle_elapsed = goose_core::sub_sat_u64(now_ns, timers.last_activity_ns);
    if idle_elapsed >= idle_ns {
        close_ws_owned_fd_timeout(conn_fd, ws, "Idle timeout", close_reply);
        return false;
    }
    let ping_interval_ns = max(idle_ns / 2, 100000000);
    if ws.send_pings_automatically && !ws.close_sent && !ws.close_received &&
        idle_elapsed >= ping_interval_ns && goose_core::sub_sat_u64(now_ns, timers.last_ping_ns) >= ping_interval_ns {
        close_reply.clear();
        realtime::send_ping(ws, "", close_reply);
        if close_reply.len > 0 {
            let _ = net::tcp_send(conn_fd, close_reply[..]);
        }
        timers.last_ping_ns = now_ns;
    }
    return true;
}

inline fn append_ws_owned_fd_rx_chunk<InBuf, OutBuf>(
    conn_fd:      i64,
    ws:           realtime::WebSocketSession&,
    in_buf:       InBuf&,
    chunk:        const u8[:],
    recvd:        i64,
    max_wire_cap: i64,
    close_reply:  OutBuf&,
) -> bool {
    guard recvd > 0 && recvd <= chunk.len else { return false; }
    guard in_buf.len <= max_wire_cap && recvd <= goose_core::sub_sat_i64(max_wire_cap, in_buf.len) else {
        close_reply.clear();
        realtime::close(
            ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "frame exceeds wire buffer capacity", close_reply,
        );
        if close_reply.len > 0 {
            let _ = net::tcp_send(conn_fd, close_reply[..]);
        }
        ws_shutdown_drain_without_close(conn_fd);
        return false;
    }
    in_buf.append(chunk[..recvd]);
    return true;
}

// Drives an upgraded WebSocket session when the caller (`serve_http_listener_buf`) owns `conn_fd`.
fn drive_ws_session_owned_fd<Stage, InBuf, FragBuf, OutBuf>(
    conn_fd:  i64,
    ws:       realtime::WebSocketSession&,
    stage:    Stage&,
    in_buf:   InBuf&,
    frag_buf: FragBuf&,
    out_wire: OutBuf&,
) {
    var chunk_buf:   u8[..65536] = [];
    var close_reply: u8[..256]   = [];
    var pmd = realtime_internal::WsPmdSessionState { .. };
    let buf_cap = realtime_internal::ws_buf_cap(in_buf);
    let max_pay_i64 = min(ws.max_payload_length, 0x7FFFFFFFFFFFFFFF) as i64;
    let max_wire_cap = if max_pay_i64 > 0 {
        min(buf_cap, goose_core::add_sat_i64(max_pay_i64, 65536))
    } else {
        buf_cap
    };
    let t0 = core::monotonic_now().as_nanos();
    var timers = realtime::WsSessionTimerState { start_ns: t0, last_activity_ns: t0, last_ping_ns: t0 };
    defer out_wire.clear();
    loop {
        let consumed = drain_ws_frames_owned_fd(
            conn_fd, ws, stage, in_buf[..], frag_buf, pmd, out_wire,
        );
        if ws.is_closed { return; }
        in_buf.compact_wire_buffer(consumed);
        if consumed > 0 {
            let act_ns = core::monotonic_now().as_nanos();
            timers.last_activity_ns = act_ns;
            timers.last_ping_ns = act_ns;
        }
        guard step_ws_owned_fd_timers(conn_fd, ws, timers, close_reply) else { return; }
        chunk_buf.clear();
        let recvd = net::tcp_recv(conn_fd, chunk_buf, 16384, 100);
        if recvd == -2 { continue; }
        guard recvd > 0 else { return; }
        let rx_ns = core::monotonic_now().as_nanos();
        timers.last_activity_ns = rx_ns;
        timers.last_ping_ns = rx_ns;
        guard append_ws_owned_fd_rx_chunk(
            conn_fd, ws, in_buf, chunk_buf[..], recvd, max_wire_cap, close_reply,
        ) else {
            return;
        }
    }
}

// Completes an RFC 6455 HTTP/1.1 WebSocket upgrade on `conn_fd`, wires route behavior limits,
// compacts `in_buf` past the HTTP request, and drives the WebSocket frame loop without closing `conn_fd`.
fn serve_http1_upgraded_ws<Stage, InBuf, FragBuf, OutBuf>(
    conn_fd:     i64,
    server:      server::HttpServer&,
    req:         const http::Request&,
    consumed:    i64,
    stage:       Stage&,
    in_buf:      InBuf&,
    ws_frag_buf: FragBuf&,
    out_wire:    OutBuf&,
) -> bool {
    let r_idx = server::find_ws_route(server, req.url[..]);
    guard r_idx >= 0 && r_idx < server.ws_routes.len else { return false; }
    var ws_res = http::Response { .. };
    out_wire.clear();
    let ws_allowed, _ = authorize_ws_upgrade_stage(server, req, r_idx, 0, ws_res, out_wire, stage);
    if !ws_allowed {
        flush_http1_cork_buf(conn_fd, out_wire);
        in_buf.compact_wire_buffer(consumed);
        return true;
    }
    reset_server_response_fast(ws_res);
    let routes = server.ws_routes[..];
    guard r_idx < routes.len else { return false; }
    let behavior = routes[r_idx].behavior;
    var ws, ok_ws = realtime::ws_upgrade_request(req, ws_res, behavior.subprotocol[..]);
    guard ok_ws else {
        out_wire.clear();
        return false;
    }
    apply_ws_behavior_limits(ws, behavior);
    negotiate_ws_route_compression(req, ws_res, ws, behavior.compression);
    out_wire.clear();
    server::serialize_http1_response(
        ws_res, server.server_name[..], out_wire, 0, resolve_server_header_policy(server),
    );
    flush_http1_cork_buf(conn_fd, out_wire);
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    in_buf.compact_wire_buffer(consumed);
    drive_ws_session_owned_fd(conn_fd, ws, stage, in_buf, ws_frag_buf, out_wire);
    return true;
}

// Negotiates RFC 7692 permessage-deflate parameters from the upgrade request and configures `ws`.
fn negotiate_ws_route_compression(
    req:         const http::Request&,
    ws_res:      http::Response&,
    ws:          realtime::WebSocketSession&,
    compression: u16,
) {
    let ua_upg = req.header("user-agent");
    guard compression != realtime::WS_COMPRESS_DISABLED && !realtime::ws_has_broken_compression(ua_upg) else {
        return;
    }
    let client_ext = req.header("sec-websocket-extensions");
    guard client_ext.len > 0 else { return; }

    let dedicated = compression == realtime::WS_COMPRESS_DEDICATED;
    let srv_cfg = realtime::PerMessageDeflateConfig {
        server_max_window_bits:     rfc::WS_PMD_MAX_WINDOW_BITS,
        client_max_window_bits:     rfc::WS_PMD_MAX_WINDOW_BITS,
        server_no_context_takeover: !dedicated,
        client_no_context_takeover: !dedicated,
    };
    let neg, ok_neg = realtime::negotiate_permessage_deflate(client_ext, srv_cfg);
    guard ok_neg else { return; }

    var ext_val: u8[..192] = [];
    realtime::append_permessage_deflate_response(neg, ext_val);
    ws_res.set_header("Sec-WebSocket-Extensions", ext_val[..]);
    let opts = realtime::WsContextTakeoverOptions {
        server_no_context: neg.server_no_context_takeover,
        client_no_context: neg.client_no_context_takeover,
    };
    ws.enable_permessage_deflate(compression, opts);
    ws.server_max_window_bits = neg.server_max_window_bits;
    ws.client_max_window_bits = neg.client_max_window_bits;
}

// Sends buffered HTTP/1.1 response frames in `out_wire` to `conn_fd`, retrying WouldBlock (`-2`)
// and compacting any partial write without discarding unsent bytes. Clears `out_wire` only when empty.
fn flush_http1_cork_buf<OutBuf>(conn_fd: i64, out_wire: OutBuf&) {
    guard out_wire.len > 0 else { return; }
    var last_progress = core::monotonic_now();
    let wire_n = out_wire.len;
    var off: i64 = 0;
    while off >= 0 && off < wire_n {
        guard off <= out_wire.len else { break; }
        let sent = net::tcp_send(conn_fd, out_wire[off..]);
        if sent > 0 && sent <= out_wire.len - off {
            off += sent;
            last_progress = core::monotonic_now();
            continue;
        }
        if sent == -2 {
            let stalled_ms = core::as_millis(core::duration_since(core::monotonic_now(), last_progress));
            if stalled_ms < 2000 {
                sleep_ms(1);
                continue;
            }
        }
        out_wire.compact_wire_buffer(off);
        return;
    }
    out_wire.clear();
}

fn try_prebody_100_continue_buf<OutBuf>(
    conn_fd:         i64,
    server:          const server::HttpServer&,
    raw:             const u8[:],
    hdr_scan_cursor: i64,
    out_wire:        OutBuf&,
    sent_100:        bool&,
) -> bool {
    guard !sent_100 && hdr_scan_cursor == 0 else { return true; }
    let hdr_end_100 = goose_core::fast_find_crlfcrlf(raw);
    guard hdr_end_100 >= 0 else { return true; }
    let exp_st = server_internal::inspect_h1_expect_100_prebody(raw, hdr_end_100, server.max_header_bytes);
    if exp_st == 1 {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
        guard out_wire.try_append("HTTP/1.1 100 Continue\r\n\r\n") else { return true; }
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
        sent_100 = true;
        return true;
    }
    if exp_st < 0 {
        var res_417 = http::Response { status_code: rfc::STATUS_EXPECTATION_FAILED, .. };
        http::set_header(res_417, "Connection", "close");
        out_wire.clear();
        let _ = try_serialize_http1_response(
            res_417, server.server_name[..], out_wire, 0, resolve_server_header_policy(server),
        );
        flush_http1_cork_buf(conn_fd, out_wire);
        return false;
    }
    return true;
}

fn dispatch_http1_connection_turn<Stage, OutBuf>(
    conn_fd:          i64,
    server:           server::HttpServer&,
    peer_ip:          const u8[:],
    req:              const http::Request&,
    stage:            Stage&,
    out_wire:         OutBuf&,
    already_sent_100: bool = false,
) -> bool {
    var res = http::Response { .. };
    let now_ns = core::monotonic_now().as_nanos();
    var sctx = server::ServerStageCtx { now_ns: now_ns, .. };
    if !server.allow_trace && req.method[..] == "TRACE" {
        res.status_code = rfc::STATUS_METHOD_NOT_ALLOWED;
        http::set_header(res, "Connection", "close");
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    } else {
        if server.trust_proxy_headers {
            server.pipeline.trust_proxy_headers = true;
        }
        var future = server_internal::new_inline_handler_future(0);
        let _ = server::execute_server_pipeline_async(
            server.pipeline, server.timer, peer_ip, req, now_ns, res, future, sctx, stage,
        );
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    }
    if server.allow_shutdown_route && req.url[..] == "/shutdown" && res.status_code == 200 {
        server.is_running = false;
    }
    if server.honor_shutdown_flag && net::shutdown_requested() {
        server.is_running = false;
    }
    let conn_hdr = res.header("Connection");
    let is_101 = res.status_code == rfc::STATUS_SWITCHING_PROTOCOLS;
    let wants_ka = server.is_running && !is_101 && !conn_hdr.eq_ascii_fold("close") &&
        (conn_hdr.eq_ascii_fold("keep-alive") || !req.is_http10);
    if !wants_ka && conn_hdr.len == 0 && !is_101 {
        http::set_header(res, "Connection", "close");
    }
    if !server.is_running && !is_101 {
        http::set_header(res, "Connection", "close");
    }
    if out_wire.len >= 12288 {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
    }
    let _ = try_emit_100_continue_prefix(sctx, res, already_sent_100, out_wire);
    server::serialize_http1_response(
        res, server.server_name[..], out_wire, 0, resolve_server_header_policy(server),
    );
    return wants_ka;
}

inline fn drain_ready_aux_h1_requests<Stage>(
    aux_conn:        i64,
    server:          server::HttpServer&,
    aux_peer_ip:     const u8[:],
    stage:           Stage&,
    aux_in:          u8[..65536]&,
    aux_frag:        u8[..65536]&,
    aux_out:         u8[>..]&,
    recv_timeout_ms: u32,
    scan_cursor:     i64&,
    sent_100:        bool&,
) -> bool {
    var aux_close = false;
    for _ in 64 {
        guard is_http1_ingress_ready_or_over_limit(server, aux_in[..], scan_cursor) else { break; }
        let keep = process_ready_http1_connection_buf(
            aux_conn, server, aux_peer_ip, stage, aux_in, aux_frag, aux_out, sent_100,
        );
        scan_cursor = 0;
        sent_100 = false;
        if !keep {
            aux_close = true;
            break;
        }
    }
    flush_http1_cork_buf(aux_conn, aux_out);
    return !aux_close && aux_out.len == 0;
}

// Serves an auxiliary concurrent connection accepted while a primary connection is idle between requests.
// Handles HTTP/2, invalid H2 prefaces (GOAWAY), HTTP/1.1 requests, and WebSocket upgrades cleanly.
fn serve_idle_aux_connection<Stage>(
    listener_fd:     i64,
    server:          server::HttpServer&,
    stage:           Stage&,
    recv_timeout_ms: u32,
) -> bool {
    guard listener_fd > 0 else { return false; }
    let aux_conn = net::tcp_accept_nonblocking(listener_fd);
    guard aux_conn > 0 else { return false; }
    defer net::tcp_close(aux_conn);
    configure_accepted_tcp_conn(aux_conn, server);
    var aux_peer_ip: u8[..64]    = [];
    var aux_in:      u8[..65536] = [];
    var aux_frag:    u8[..65536] = [];
    var aux_out:     u8[>..]     = [];
    var aux_chunk:   u8[..4096]  = [];
    var proxy_verified, ok_peer = init_listener_peer_and_proxy(aux_conn, server, aux_peer_ip, aux_out);
    guard ok_peer else { return true; }
    var h1_started:  bool = false;
    var scan_cursor: i64  = 0;
    var sent_100:    bool = false;
    var ticks:       i64  = 0;
    while ticks < 10 {
        aux_chunk.clear();
        let recvd = net::tcp_recv(aux_conn, aux_chunk, 4096, 15);
        if recvd == -2 {
            ticks += 1;
            continue;
        }
        guard server::try_append_recv_chunk(recvd, aux_chunk, aux_in) else { break; }
        ticks = 0;
        guard drive_listener_proxy_preface(
            aux_conn, server, aux_in, aux_peer_ip, aux_out, recv_timeout_ms, proxy_verified, scan_cursor,
        ) else {
            break;
        }
        if !h1_started {
            if server::is_partial_h2_client_preface(aux_in[..]) { continue; }
            if server::is_h2_client_preface(aux_in[..]) {
                let _ = serve_h2_connection_buf(server, aux_conn, aux_in, recv_timeout_ms);
                break;
            }
            if is_invalid_connection_preface(aux_in[..]) {
                send_h2_preface_protocol_error(aux_conn);
                break;
            }
            if aux_in.len > 0 { h1_started = true; }
        }
        guard drain_ready_aux_h1_requests(
            aux_conn, server, aux_peer_ip[..], stage, aux_in, aux_frag, aux_out,
            recv_timeout_ms, scan_cursor, sent_100,
        ) else {
            break;
        }
        if !try_prebody_100_continue_buf(aux_conn, server, aux_in[..], scan_cursor, aux_out, sent_100) {
            break;
        }
    }
    flush_http1_cork_buf(aux_conn, aux_out);
    return true;
}

// Processes a complete buffered HTTP/1.1 request in `in_buf` (WebSocket upgrade or HTTP/1.1 pipeline turn).
// Returns true if the connection loop should continue reading another keep-alive request.
fn process_ready_http1_connection_buf<Stage, InBuf, FragBuf, OutBuf>(
    conn_fd:          i64,
    server:           server::HttpServer&,
    peer_ip:          const u8[:],
    stage:            Stage&,
    in_buf:           InBuf&,
    ws_frag_buf:      FragBuf&,
    out_wire:         OutBuf&,
    already_sent_100: bool = false,
) -> bool {
    var req = http::new_request("GET", "");
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        in_buf[..], req, server.max_header_bytes, server.max_body_bytes,
    );
    guard parse_st == server::H1WireParseStatus.Ok && consumed > 0 else {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
        emit_h1_parse_status_error(server, parse_st, out_wire);
        flush_http1_cork_buf(conn_fd, out_wire);
        return false;
    }
    let is_tr, _ = try_reject_disallowed_trace(server, req.method[..], out_wire);
    if is_tr {
        flush_http1_cork_buf(conn_fd, out_wire);
        return false;
    }
    if realtime::is_websocket_upgrade_request(req) {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
        if serve_http1_upgraded_ws(conn_fd, server, req, consumed, stage, in_buf, ws_frag_buf, out_wire) {
            return false;
        }
    }
    let rej_ws, _ = try_reject_invalid_ws_upgrade(server, req, out_wire);
    if rej_ws {
        flush_http1_cork_buf(conn_fd, out_wire);
        return false;
    }
    let now_ns = core::monotonic_now().as_nanos();
    var h2_sess = server_internal::new_h2_server_session(server.server_name[..], div_euclid(now_ns, 1000000));
    defer server_internal::cleanup_h2_server_session(h2_sess, server.pipeline);
    if server_internal::try_upgrade_h1_to_h2c(
        h2_sess, server.pipeline, server.timer, server.server_name[..],
        server.max_h2_concurrent_streams, server.max_header_bytes, server.omit_server_header,
        peer_ip, req, now_ns, out_wire, stage,
    ) {
        flush_http1_cork_buf(conn_fd, out_wire);
        guard out_wire.len == 0 else { return false; }
        in_buf.compact_wire_buffer(consumed);
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
        let _ = run_h2_session_loop(server, conn_fd, h2_sess, peer_ip, in_buf, stage, 500);
        return false;
    }
    let wants_ka = dispatch_http1_connection_turn(
        conn_fd, server, peer_ip, req, stage, out_wire, already_sent_100,
    );
    in_buf.compact_wire_buffer(consumed);
    return wants_ka;
}

// RFC 9113 Section 3.4: HTTP/2 Connection Preface - An invalid connection preface MUST be treated as a PROTOCOL_ERROR connection error; connection termination without GOAWAY is permitted.
inline fn is_invalid_connection_preface(in_buf: const u8[:]) -> bool {
    return goose_core::starts_with(in_buf, "PRI ") || goose_core::starts_with(in_buf, "INVALID CONNECTION");
}

// RFC 9113 Section 3.4: HTTP/2 Connection Preface - Emits GOAWAY(PROTOCOL_ERROR) before closing.
const H2_GOAWAY_PROTOCOL_ERROR_FRAME: u8[17] = [
    0x00, 0x00, 0x08, 0x07, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];

inline fn send_h2_preface_protocol_error(conn_fd: i64) {
    let frame_n = H2_GOAWAY_PROTOCOL_ERROR_FRAME.len;
    var off: i64 = 0;
    while off >= 0 && off < frame_n {
        let n = net::tcp_send(conn_fd, H2_GOAWAY_PROTOCOL_ERROR_FRAME[off..]);
        let rem = H2_GOAWAY_PROTOCOL_ERROR_FRAME.len - off;
        guard n > 0 && n <= rem else { break; }
        off += n;
    }
}

// Handles a newly received HTTP/2 preface or invalid connection preface in `in_buf`.
// Returns true if the connection was handled/terminated as HTTP/2 or invalid preface.
fn try_dispatch_h2_or_invalid_preface_buf<InBuf>(
    server:          server::HttpServer&,
    conn_fd:         i64,
    in_buf:          InBuf&,
    recv_timeout_ms: u32,
) -> bool {
    guard !server::is_partial_h2_client_preface(in_buf[..]) else { return false; }
    if server::is_h2_client_preface(in_buf[..]) {
        let _ = serve_h2_connection_buf(server, conn_fd, in_buf, recv_timeout_ms);
        return true;
    }
    if is_invalid_connection_preface(in_buf[..]) {
        send_h2_preface_protocol_error(conn_fd);
        return true;
    }
    return false;
}

// Handles an idle poll timeout (`recvd == -2`) on `conn_fd`, polling `listener_fd` for auxiliary connections
// without resetting the primary connection's idle timeout counter or exceeding `server.max_connections`.
inline fn step_idle_connection_poll<Stage>(
    listener_fd:     i64,
    server:          server::HttpServer&,
    stage:           Stage&,
    in_buf_len:      i64,
    recv_timeout_ms: u32,
    idle_ticks:      i64&,
    allow_aux:       bool = true,
) {
    if allow_aux && in_buf_len == 0 && server.max_connections <= 0 {
        let _ = serve_idle_aux_connection(listener_fd, server, stage, recv_timeout_ms);
    }
    idle_ticks += 1;
}

inline fn is_listener_conn_deadline_exceeded(
    server:         const server::HttpServer&,
    in_buf:         const u8[:],
    phase_start_ns: u64,
    idle_start_ns:  u64,
) -> bool {
    let now_ns = core::monotonic_now().as_nanos();
    if in_buf.len == 0 {
        guard server.idle_timeout_ms > 0 else { return false; }
        let idle_ms = div_euclid(goose_core::sub_sat_u64(now_ns, idle_start_ns), 1000000);
        return idle_ms >= server.idle_timeout_ms;
    }
    let has_hdr_end = goose_core::fast_find_crlfcrlf(in_buf) >= 0;
    let limit_ms = if !has_hdr_end { server.read_header_timeout_ms } else { server.read_body_timeout_ms };
    guard limit_ms > 0 else { return false; }
    let elapsed_ms = div_euclid(goose_core::sub_sat_u64(now_ns, phase_start_ns), 1000000);
    return elapsed_ms >= limit_ms;
}

// Polls `conn_fd` once and appends received bytes to `in_buf`, handling idle timeouts and HTTP/2 prefaces.
// Returns true if the caller should continue polling `conn_fd`, or false if the connection is complete/closed.
fn poll_http_connection_ingress_buf<Stage, InBuf>(
    listener_fd:     i64,
    conn_fd:         i64,
    server:          server::HttpServer&,
    stage:           Stage&,
    in_buf:          InBuf&,
    poll_ms:         u32,
    recv_timeout_ms: u32,
    idle_ticks:      i64&,
    h1_started:      bool = false,
) -> bool {
    var chunk: u8[..4096] = [];
    let recvd = net::tcp_recv(conn_fd, chunk, 4096, poll_ms);
    if recvd == -2 {
        step_idle_connection_poll(listener_fd, server, stage, in_buf.len, recv_timeout_ms, idle_ticks);
        return idle_ticks < 25;
    }
    guard server::try_append_recv_chunk(recvd, chunk, in_buf) else { return false; }
    idle_ticks = 0;
    if h1_started { return true; }
    return !try_dispatch_h2_or_invalid_preface_buf(server, conn_fd, in_buf, recv_timeout_ms);
}

fn consume_tls_socket_proxy_protocol(
    server:  const server::HttpServer&,
    conn:    i64,
    peer_ip: u8[..64]&,
) -> bool {
    net::tcp_get_peer_ip(conn, peer_ip);
    guard server::is_trusted_proxy_protocol_peer(server, peer_ip[..]) else {
        return false;
    }
    let deadline_ms: i64 = if server.read_header_timeout_ms > 0 {
        server.read_header_timeout_ms
    } else if server.tls_handshake_timeout_ms > 0 {
        server.tls_handshake_timeout_ms
    } else {
        5000
    };
    let start_t = core::monotonic_now();
    var peek_buf: u8[536] = [0; 536];
    var hdr = net::ProxyHeader { .. };
    var consumed: i64 = 0;
    var parsed = false;
    loop {
        let elapsed_ms = core::as_millis(core::duration_since(core::monotonic_now(), start_t));
        guard elapsed_ms < deadline_ms else { return false; }
        let pn = net::tcp_recv_peek(conn, peek_buf[..]);
        if pn == -2 {
            sleep_ms(1);
            continue;
        }
        guard pn > 0 && pn <= 536 else { return false; }
        let h_cur, c_cur, ok_cur = net::parse_proxy_header(peek_buf[..pn]);
        if ok_cur && c_cur > 0 && c_cur <= pn {
            // Defense(pp2-tcp-stream): Reject PROXY v2 DATAGRAM headers on TCP listeners.
            guard h_cur.transport != net::ProxyTransportProtocol.Datagram else { return false; }
            hdr = h_cur;
            consumed = c_cur;
            parsed = true;
            break;
        }
        guard pn < 536 && is_partial_proxy_preface(peek_buf[..pn], 536) else { return false; }
        sleep_ms(1);
    }
    guard parsed && consumed > 0 && consumed <= 536 else { return false; }
    var rem = peek_buf[..consumed];
    while rem.len > 0 {
        let elapsed_ms = core::as_millis(core::duration_since(core::monotonic_now(), start_t));
        guard elapsed_ms < deadline_ms else { return false; }
        let rem_tmo = max(deadline_ms - elapsed_ms, 1) as u32;
        let r = net::tcp_recv_slice(conn, rem, rem_tmo);
        guard r > 0 else { return false; }
        if r >= rem.len {
            break;
        }
        rem = rem[r..];
    }
    if hdr.src_ip_str.len > 0 {
        let _ = peer_ip.try_set(hdr.src_ip_str[..]);
    }
    return true;
}

inline fn cork_should_close(cork: const core::CorkBuffer&, ok: bool) -> bool {
    return !ok || server::response_wire_has_connection_close(cork.cork_as_slice());
}

fn configure_accepted_tcp_conn(conn: i64, server: const server::HttpServer&) {
    let _ = net::tcp_set_nodelay(conn, server.tcp_nodelay);
    if server.tcp_user_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(conn, server.tcp_user_timeout_ms);
    }
}

inline fn upgrade_header_has_websocket(h_val: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(h_val, ',');
    loop {
        let item, has = goose_core::token_next(tok);
        guard has else { break; }
        if item.trim_lws().eq_ascii_fold("websocket") {
            return true;
        }
    }
    return false;
}

// Checks whether an HTTP/1.1 response header block is a `101 Switching Protocols` WebSocket upgrade,
// inspecting only the status line and headers before `\r\n\r\n` (never the response body).
fn is_ws_101_response_head(wire: const u8[:]) -> bool, const u8[:] {
    let hdr_end = goose_core::fast_find_crlfcrlf(wire);
    guard hdr_end > 13 && hdr_end <= wire.len else { return false, ""; }
    let head = wire[..hdr_end];
    guard goose_core::starts_with(head, "HTTP/1.1 101 ") else { return false, ""; }
    let first_nl = goose_core::find_crlf(head);
    guard first_nl >= 0 else { return false, ""; }
    let head_n = head.len;
    var pos = first_nl + 2;
    while pos >= 0 && pos < head_n {
        let rem = head[pos..];
        let line_end = goose_core::find_crlf(rem);
        let line = if line_end >= 0 && line_end <= rem.len { rem[..line_end] } else { rem };
        let h_name, h_val, has_col = line.split_once_byte(':');
        if has_col && h_name.trim_lws().eq_ascii_fold("upgrade") && upgrade_header_has_websocket(h_val) {
            return true, head;
        }
        guard line_end >= 0 && line_end <= rem.len - 2 else { break; }
        pos += line_end + 2;
    }
    return false, "";
}

fn serve_pipe_ws_session<Stage>(
    conn:  i64,
    ws:    realtime::WebSocketSession&,
    pipe:  core::PipeBuffer&,
    stage: Stage&,
) {
    var ws_in:    u8[..65536] = [];
    var ws_frag:  u8[..65536] = [];
    var out_wire: u8[>..]     = [];
    let rem = pipe.readable_slice();
    let take = min(rem.len, ws_in.cap);
    if take > 0 && take <= rem.len && ws_in.try_append(rem[..take]) {
        pipe.advance_to(ws_in.len, ws_in.len);
    }
    realtime::serve_ws_session_buf(conn, ws, stage, ws_in, ws_frag, out_wire, false);
}

fn serve_page_ring_ws_session<Stage>(
    conn:  i64,
    ws:    realtime::WebSocketSession&,
    ring:  core::PageRingBuffer&,
    stage: Stage&,
) {
    var ws_in:    u8[..65536] = [];
    var ws_frag:  u8[..65536] = [];
    var out_wire: u8[>..]     = [];
    ws_in.resize(65536, 0);
    let peek_n = ring.page_ring_peek(ws_in[..]);
    if peek_n > 0 && peek_n <= ws_in.len {
        ws_in.resize(peek_n, 0);
        let _ = ring.page_ring_discard(peek_n);
    } else {
        ws_in.clear();
    }
    realtime::serve_ws_session_buf(conn, ws, stage, ws_in, ws_frag, out_wire, false);
}

inline fn step_tls_ws_readable_pipe<Stage>(
    conn:      i64,
    slot_idx:  u16,
    stage:     Stage&,
    ws:        realtime::WebSocketSession&,
    pmd_state: realtime_internal::WsPmdSessionState&,
    pipe:      core::PipeBuffer&,
    frame_buf: u8[..65600]&,
    reply_buf: u8[..16384]&,
    app_buf:   u8[>..]&,
    cork:      core::CorkBuffer&,
) -> i32 {
    let unread = pipe.readable_slice();
    guard unread.len >= 2 else { return 0; }
    frame_buf.clear();
    let take = min(unread.len, frame_buf.cap);
    guard frame_buf.try_append(unread[..take]) else { return -1; }
    reply_buf.clear();
    let c, handled, view = realtime_internal::consume_frame_view_into(
        ws, frame_buf[..], ws.frag_buffer, ws.frag_buffer.cap, reply_buf,
    );
    if reply_buf.len > 0 {
        cork.cork_reset();
        let _ = cork.cork_write(reply_buf[..]);
        if server::tls_flush_cork(conn, slot_idx, cork) <= 0 { return -1; }
    }
    guard handled else { return 0; }
    if realtime_internal::is_ws_data_message(view) {
        let tls_tr = net::Transport.Tls {
            fd:            conn,
            record_seq_rx: 0,
            record_seq_tx: 0,
            cipher_slot:   slot_idx,
            cipher_gen:    tls::cipher_slot_generation(slot_idx),
        };
        realtime_internal::dispatch_ws_data_turn(tls_tr, ws, stage, view, pmd_state, app_buf, reply_buf);
    }
    if c > 0 { pipe.advance_to(c, c); }
    return if ws.is_closed { -1 } else { 1 };
}

fn serve_tls_pipe_ws_session(
    conn:     i64,
    slot_idx: u16,
    ws:       realtime::WebSocketSession&,
    pipe:     core::PipeBuffer&,
    cork:     core::CorkBuffer&,
) {
    var stage = wire::NoOpStage {};
    var pmd_state = realtime_internal::WsPmdSessionState { .. };
    var frame_buf: u8[..65600] = [];
    var reply_buf: u8[..16384] = [];
    var app_buf:   u8[>..]     = [];
    loop {
        let rc = step_tls_ws_readable_pipe(
            conn, slot_idx, stage, ws, pmd_state, pipe, frame_buf, reply_buf, app_buf, cork,
        );
        if rc < 0 { break; }
        if rc > 0 { continue; }
        let recvd = server::tls_recv_pipe(conn, slot_idx, pipe, 4096, 500);
        if recvd <= 0 { break; }
    }
}

fn finish_cork_tcp_step(conn: i64, cork: core::CorkBuffer&, ok: bool) -> bool {
    let should_close = cork_should_close(cork, ok);
    let sent = if cork.cork_pending() > 0 { net::tcp_flush_cork(conn, cork) } else { 1 };
    return ok && sent > 0 && !should_close;
}

// WireFlushMode controls whether `flush_wire_cork_or_grow` checks the response for
// `Connection: close` or forces transmission without closing (for 101 upgrades).
// Default is `CheckClose`.
enum WireFlushMode {
    // Inspect the serialized response for `Connection: close` and return false to close.
    CheckClose,
    // Flush serialized bytes (such as `101 Switching Protocols`) and keep the socket open
    // for the upgraded protocol even when normal close checks would run.
    ForceUpgrade,
}

fn flush_wire_cork_or_grow(
    conn:    i64,
    cork:    core::CorkBuffer&,
    big_out: const u8[:],
    ok:      bool,
    mode:    WireFlushMode = WireFlushMode.CheckClose,
) -> bool {
    let force_tx = mode == WireFlushMode.ForceUpgrade;
    if big_out.len <= core::CORK_BUFFER_CAP {
        cork.cork_reset();
        if big_out.len > 0 {
            let _ = cork.cork_write(big_out);
        }
        if force_tx {
            let sent = if cork.cork_pending() > 0 { net::tcp_flush_cork(conn, cork) } else { 1 };
            return ok && sent > 0;
        }
        return finish_cork_tcp_step(conn, cork, ok);
    }
    let should_close = !force_tx && (!ok || server::response_wire_has_connection_close(big_out));
    var sent_ok = true;
    let out_n = big_out.len;
    var off: i64 = 0;
    var last_progress = core::monotonic_now();
    while off < out_n {
        let sent = net::tcp_send(conn, big_out[off..]);
        if sent > 0 && sent <= big_out.len - off {
            off += sent;
            last_progress = core::monotonic_now();
            continue;
        }
        if sent == -2 {
            let stalled_ms = core::as_millis(core::duration_since(core::monotonic_now(), last_progress));
            if stalled_ms < 2000 {
                sleep_ms(1);
                continue;
            }
        }
        sent_ok = false;
        break;
    }
    return ok && sent_ok && (force_tx || !should_close);
}

fn finish_page_ring_dispatch<Stage>(
    conn:      i64,
    ring:      core::PageRingBuffer&,
    cork:      core::CorkBuffer&,
    big_out:   const u8[:],
    h2_sess:   H2ServerSession&,
    ok_handle: bool,
    stage:     Stage&,
) -> bool {
    if ok_handle && h2_sess.ws_handoff.upgraded {
        guard flush_wire_cork_or_grow(
            conn, cork, big_out, true, WireFlushMode.ForceUpgrade,
        ) else {
            return false;
        }
        var ws_sess = materialize_ws_session(h2_sess.ws_handoff);
        serve_page_ring_ws_session(conn, ws_sess, ring, stage);
        return false;
    }
    return flush_wire_cork_or_grow(conn, cork, big_out, ok_handle);
}

fn step_page_ring_conn<Stage>(
    server:        server::HttpServer&,
    conn:          i64,
    peer_ip:       const u8[:],
    ring:          core::PageRingBuffer&,
    cork:          core::CorkBuffer&,
    big_out:       u8[>..]&,
    peek_chunk:    ReactorIngressBuf&,
    reactor_state: ReactorState&,
    h2_idx:        i64,
    stage:         Stage&,
) -> bool {
    guard h2_idx >= 0 && h2_idx < reactor_state.h2_sessions.len else { return false; }
    let h2_sess .= reactor_state.h2_sessions[h2_idx];
    if ring.count > 0 {
        big_out.clear();
        let handled, ok_buf = server::handle_connection_page_ring_scratch_h2(
            server, peer_ip, ring, core::monotonic_now().as_nanos(), big_out, peek_chunk, h2_sess, stage,
        );
        if handled > 0 || big_out.len > 0 || !ok_buf || h2_sess.ws_handoff.upgraded {
            return finish_page_ring_dispatch(conn, ring, cork, big_out[..], h2_sess, ok_buf, stage);
        }
    }
    let recv_ms = resolve_server_recv_timeout_ms(server, ring.count > 0);
    let recvd = ring.page_ring_recv(conn, 65536, recv_ms);
    guard recvd > 0 else { return false; }
    let now_ns = core::monotonic_now().as_nanos();
    big_out.clear();
    let _, ok_handle = server::handle_connection_page_ring_scratch_h2(
        server, peer_ip, ring, now_ns, big_out, peek_chunk, h2_sess, stage,
    );
    return finish_page_ring_dispatch(conn, ring, cork, big_out[..], h2_sess, ok_handle, stage);
}

// Defense(page-ring-h2-persist): Allocates one h2_idx per TCP connection across turns with
// deferred free; removing resets H2 connection state between reads.
fn drive_page_ring_conn<Stage>(
    server:        server::HttpServer&,
    conn:          i64,
    ring:          core::PageRingBuffer&,
    cork:          core::CorkBuffer&,
    big_out:       u8[>..]&,
    peek_chunk:    ReactorIngressBuf&,
    reactor_state: ReactorState&,
    peer_ip:       u8[..64]&,
    stage:         Stage&,
) {
    configure_accepted_tcp_conn(conn, server);
    defer net::tcp_close(conn);

    ring.page_ring_clear();
    cork.cork_reset();
    net::tcp_get_peer_ip(conn, peer_ip);
    let h2_idx = server::alloc_temp_h2_session(
        reactor_state,
        server.pipeline,
        server.server_name[..],
        core::monotonic_now().as_nanos(),
        server.max_h2_concurrent_streams,
    );
    guard h2_idx >= 0 && h2_idx < reactor_state.h2_sessions.len else { return; }
    defer server::free_worker_h2_session(reactor_state, h2_idx as i32, server.pipeline);

    while !server::should_stop(server) {
        if !step_page_ring_conn(
            server, conn, peer_ip[..], ring, cork, big_out, peek_chunk, reactor_state, h2_idx, stage,
        ) {
            break;
        }
    }
}

// Executes a live TCP accept and dispatch loop using hardware page-mirrored ring buffer (PageRingBuffer) and `<Stage>`.
fn serve_page_ring_loop<Stage>(
    server:          server::HttpServer&,
    listener_fd:     i64,
    max_connections: i64,
    ring:            core::PageRingBuffer&,
    stage:           Stage&,
) -> i64 {
    var cork = core::new_cork_buffer();
    var big_out: u8[>..] = [];
    var peek_chunk = ReactorIngressBuf { .. };
    var reactor_state = ReactorState { .. };
    var peer_ip:      u8[..64] = [];
    var total_served: i64      = 0;
    server::init_run_state(server);

    while !server::should_stop(server) && (max_connections == 0 || total_served < max_connections) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn <= 0 {
            continue;
        }
        drive_page_ring_conn(server, conn, ring, cork, big_out, peek_chunk, reactor_state, peer_ip, stage);
        if total_served < goose_core::I64_MAX {
            total_served += 1;
        }
    }
    server.is_running = false;

    return total_served;
}

// Executes a live TCP accept and dispatch loop using hardware page-mirrored ring buffer (PageRingBuffer).
fn serve_page_ring_loop(
    server:          server::HttpServer&,
    listener_fd:     i64,
    max_connections: i64,
    ring:            core::PageRingBuffer&,
) -> i64 {
    var noop = wire::NoOpStage {};
    return serve_page_ring_loop(server, listener_fd, max_connections, ring, noop);
}

fn finish_pipe_loop_dispatch<Stage>(
    conn:    i64,
    pipe:    core::PipeBuffer&,
    cork:    core::CorkBuffer&,
    big_out: const u8[:],
    h2_sess: H2ServerSession&,
    ok:      bool,
    stage:   Stage&,
) -> bool {
    if ok && h2_sess.ws_handoff.upgraded {
        guard flush_wire_cork_or_grow(
            conn, cork, big_out, true, WireFlushMode.ForceUpgrade,
        ) else {
            return false;
        }
        var ws_sess = materialize_ws_session(h2_sess.ws_handoff);
        serve_pipe_ws_session(conn, ws_sess, pipe, stage);
        return false;
    }
    return flush_wire_cork_or_grow(conn, cork, big_out, ok);
}

fn step_pipe_loop_conn<Stage>(
    server:  server::HttpServer&,
    conn:    i64,
    peer_ip: const u8[:],
    pipe:    core::PipeBuffer&,
    cork:    core::CorkBuffer&,
    big_out: u8[>..]&,
    h2_sess: H2ServerSession&,
    stage:   Stage&,
) -> bool {
    guard !server::should_stop(server) else { return false; }
    if pipe.readable_len() > 0 {
        big_out.clear();
        let handled, ok_buf = server::handle_connection_pipe(
            server, peer_ip, pipe, core::monotonic_now().as_nanos(), big_out, h2_sess, stage,
        );
        if handled > 0 || big_out.len > 0 || !ok_buf || h2_sess.ws_handoff.upgraded {
            return finish_pipe_loop_dispatch(conn, pipe, cork, big_out[..], h2_sess, ok_buf, stage);
        }
    }
    let recv_ms = resolve_server_recv_timeout_ms(server, pipe.readable_len() > 0);
    let recvd = net::tcp_recv_pipe(conn, pipe, 4096, recv_ms);
    guard recvd > 0 else { return false; }
    let now_ns = core::monotonic_now().as_nanos();
    big_out.clear();
    let _, ok = server::handle_connection_pipe(
        server, peer_ip, pipe, now_ns, big_out, h2_sess, stage,
    );
    return finish_pipe_loop_dispatch(conn, pipe, cork, big_out[..], h2_sess, ok, stage);
}

// Executes a live TCP accept and dispatch loop using standard PipeBuffer and `<Stage>`.
fn serve_pipe_loop<Stage>(
    server:          server::HttpServer&,
    listener_fd:     i64,
    max_connections: i64,
    stage:           Stage&,
) -> i64 {
    var pipe = core::new_pipe_buffer();
    var cork = core::new_cork_buffer();
    var big_out:      u8[>..]  = [];
    var peer_ip:      u8[..64] = [];
    var total_served: i64      = 0;
    server::init_run_state(server);

    while !server::should_stop(server) && (max_connections == 0 || total_served < max_connections) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn <= 0 {
            continue;
        }
        configure_accepted_tcp_conn(conn, server);
        defer net::tcp_close(conn);

        pipe.pipe_reset();
        cork.cork_reset();
        net::tcp_get_peer_ip(conn, peer_ip);
        let now_ms = div_euclid(core::monotonic_now().as_nanos(), 1000000);
        var h2_sess = server_internal::new_h2_server_session(server.server_name[..], now_ms);
        defer server_internal::cleanup_h2_server_session(h2_sess, server.pipeline);
        let max_streams = if server.max_h2_concurrent_streams > 0 { server.max_h2_concurrent_streams } else { 100 };
        h2_sess.conn.max_concurrent_streams = min(max_streams, h2_sess.stream_slots.cap as u32);

        while step_pipe_loop_conn(server, conn, peer_ip[..], pipe, cork, big_out, h2_sess, stage) {}
        total_served += 1;
    }
    server.is_running = false;

    return total_served;
}

// Executes a live TCP accept and dispatch loop using standard PipeBuffer.
fn serve_pipe_loop(server: server::HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64 {
    var noop = wire::NoOpStage {};
    return serve_pipe_loop(server, listener_fd, max_connections, noop);
}

inline fn build_sni_server_handshake_config(
    server:      const server::HttpServer&,
    sni_host:    const u8[:],
    default_cfg: const tls::ServerHandshakeConfig&,
) -> tls::ServerHandshakeConfig {
    let mtls_pol, has_pol = server::resolve_sni_mtls_policy(server, sni_host);
    let override_active = has_pol && mtls_pol.has_mtls_override;
    let eff_mode = if override_active {
        tls::effective_client_auth_mode(mtls_pol.client_auth_mode, mtls_pol.require_client_cert)
    } else {
        tls::effective_client_auth_mode(default_cfg.client_auth_mode, default_cfg.require_client_cert)
    };
    let eff_req_cert = eff_mode == tls::TlsClientAuthMode.Required;
    let eff_trust = if override_active { mtls_pol.client_trust_store } else { default_cfg.client_trust_store };
    let ocsp_h, has_ocsp = server::lookup_sni_ocsp_handle(server.sni_registry, sni_host);
    let eff_ocsp = if has_ocsp { ocsp_h } else { tls::OcspStapleHandle { .. } };
    let eff_req_alpn = default_cfg.require_alpn_match || server.tls_alpn_wire.len > 0 || default_cfg.alpn.len > 0;
    return tls::ServerHandshakeConfig {
        alpn:                 default_cfg.alpn,
        stapled_ocsp:         eff_ocsp,
        handshake_timeout_ms: default_cfg.handshake_timeout_ms,
        keylog_file:          default_cfg.keylog_file,
        require_client_cert:  eff_req_cert,
        client_auth_mode:     eff_mode,
        client_trust_store:   eff_trust,
        require_alpn_match:   eff_req_alpn,
        ..
    };
}

// Performs blocking pre-handshake SNI selection when `server::sni_registry_count(server.sni_registry) > 0`,
// applies per-SNI mTLS overrides when configured, and reports the client-offered SNI hostname in `out_sni`.
fn server_accept_tls_handshake_with_sni(
    server:      const server::HttpServer&,
    conn_fd:     i64,
    default_cfg: const tls::ServerHandshakeConfig&,
    out_sni:     u8[..255]&,
) -> u16, bool {
    out_sni.clear();
    guard conn_fd > 0 else { return 0xFFFF, false; }
    if server::sni_registry_count(server.sni_registry) <= 0 {
        guard default_cfg.cert_der.len > 0 else { return 0xFFFF, false; }
        return tls::server_handshake(conn_fd, default_cfg);
    }

    var ch_msg: u8[..16384] = [];
    guard tls::read_client_hello(conn_fd, ch_msg, default_cfg.handshake_timeout_ms) else {
        return 0xFFFF, false;
    }

    var ok_sni = false;
    var sni_host: u8[..255] = [];
    let has_sni = tls::extract_client_hello_sni(ch_msg[..], sni_host);
    if has_sni {
        let _ = out_sni.try_set(sni_host[..]);
        let creds, matched_sni = server::resolve_sni_credentials(server, sni_host[..]);
        ok_sni = matched_sni;
        if ok_sni {
            var sni_cfg = build_sni_server_handshake_config(server, sni_host[..], default_cfg);
            defer tls::release_server_credentials(sni_cfg);
            guard tls::load_server_credentials_pem(creds.cert_pem, creds.key_pem, sni_cfg) else {
                return 0xFFFF, false;
            }
            return tls::server_handshake_with_ch(conn_fd, ch_msg[..], sni_cfg);
        }
    }
    // Defense(tls-sni-mtls-strict): Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides exist.
    if !ok_sni && server::sni_registry_has_mtls_override(server.sni_registry) {
        return 0xFFFF, false;
    }

    guard default_cfg.cert_der.len > 0 else { return 0xFFFF, false; }
    return tls::server_handshake_with_ch(conn_fd, ch_msg[..], default_cfg);
}

fn server_accept_tls_handshake(
    server:      const server::HttpServer&,
    conn_fd:     i64,
    default_cfg: const tls::ServerHandshakeConfig&,
) -> u16, bool {
    var unused_sni: u8[..255] = [];
    return server_accept_tls_handshake_with_sni(server, conn_fd, default_cfg, unused_sni);
}

fn finish_tls_loop_dispatch(
    conn:     i64,
    slot_idx: u16,
    pipe:     core::PipeBuffer&,
    cork:     core::CorkBuffer&,
    h2_sess:  H2ServerSession&,
    ok:       bool,
) -> bool {
    if ok && h2_sess.ws_handoff.upgraded {
        let sent = if cork.cork_pending() > 0 { server::tls_flush_cork(conn, slot_idx, cork) } else { 1 };
        guard sent > 0 else { return false; }
        var ws_sess = materialize_ws_session(h2_sess.ws_handoff);
        serve_tls_pipe_ws_session(conn, slot_idx, ws_sess, pipe, cork);
        return false;
    }
    let should_close = cork_should_close(cork, ok);
    let sent = if cork.cork_pending() > 0 { server::tls_flush_cork(conn, slot_idx, cork) } else { 1 };
    return ok && sent > 0 && !should_close;
}

fn step_tls_loop_conn_sess(
    server:   server::HttpServer&,
    conn:     i64,
    slot_idx: u16,
    peer_ip:  const u8[:],
    pipe:     core::PipeBuffer&,
    cork:     core::CorkBuffer&,
    h2_sess:  H2ServerSession&,
) -> bool {
    h2_sess.is_tls_conn = true;
    h2_sess.sni_registry = server.sni_registry;
    if pipe.readable_len() > 0 {
        let handled, ok_buf = server::handle_connection_pipe(
            server, peer_ip, pipe, core::monotonic_now().as_nanos(), cork, h2_sess,
        );
        if handled > 0 || cork.cork_pending() > 0 || !ok_buf || h2_sess.ws_handoff.upgraded {
            return finish_tls_loop_dispatch(conn, slot_idx, pipe, cork, h2_sess, ok_buf);
        }
    }
    let recv_ms = resolve_server_recv_timeout_ms(server, pipe.readable_len() > 0);
    let recvd = server::tls_recv_pipe(conn, slot_idx, pipe, 4096, recv_ms);
    guard recvd > 0 else { return false; }

    let now_ns = core::monotonic_now().as_nanos();
    let _, ok = server::handle_connection_pipe(
        server, peer_ip, pipe, now_ns, cork, h2_sess,
    );
    return finish_tls_loop_dispatch(conn, slot_idx, pipe, cork, h2_sess, ok);
}

// Incremental Sans-IO pipeline handler using hardware page-mirrored ring buffer (PageRingBuffer) and `<Stage>`.
// Eliminates buffer wraparound splitting and memmove compaction during streaming request processing.
fn handle_page_ring_h2_preface<Stage, B>(
    server:     server::HttpServer&,
    client_ip:  const u8[:],
    ring:       core::PageRingBuffer&,
    peek_slice: const u8[:],
    now_ns:     u64,
    wire_out:   B&,
    h2_sess:    H2ServerSession&,
    out_done:   bool&,
    out_ok:     bool&,
    stage:      Stage&,
) -> i64 {
    var pref_len: i64 = 0;
    if !h2_sess.preface_handled {
        if server::is_partial_h2_client_preface(peek_slice) {
            out_done = true;
            out_ok = true;
            return 0;
        }
        guard server::is_h2_client_preface(peek_slice) else {
            out_done = false;
            out_ok = true;
            return 0;
        }
        let max_streams = if server.max_h2_concurrent_streams > 0 { server.max_h2_concurrent_streams } else { 100 };
        h2_sess.conn.max_concurrent_streams = min(max_streams, h2_sess.stream_slots.cap as u32);
        let plen, pref_ok = prepare_h2_server_preface(h2_sess, server, peek_slice, wire_out);
        guard pref_ok && plen >= 0 && plen <= peek_slice.len else {
            out_done = true;
            out_ok = false;
            ring.page_ring_clear();
            return 0;
        }
        pref_len = plen;
    }
    let consumed_body, ok_h2 = server_internal::handle_h2_server_ingress(
        h2_sess,
        server.pipeline,
        server.timer,
        client_ip,
        peek_slice[pref_len..],
        div_euclid(now_ns, 1000000),
        wire_out,
        stage,
    );
    let consumed_h2 = goose_core::add_sat_i64(pref_len, consumed_body);
    out_done = true;
    out_ok = ok_h2;
    if ok_h2 {
        if consumed_h2 > 0 {
            ring.page_ring_discard(consumed_h2);
            server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
            return 1;
        }
        return if wire_out.len > 0 { 1 } else { 0 };
    }
    ring.page_ring_clear();
    return 0;
}

inline fn verify_mmap_transfer_complete(
    offset:    u64,
    file_size: u64,
    prev_len:  i64,
    hdr_len:   i64,
    cur_len:   i64,
) -> bool {
    let exp_len = goose_core::add_sat_i64(goose_core::add_sat_i64(prev_len, hdr_len), file_size as i64);
    return offset == file_size && cur_len == exp_len;
}

fn init_listener_peer_and_proxy<OutBuf>(
    conn_fd:  i64,
    server:   server::HttpServer&,
    peer_ip:  u8[..64]&,
    out_wire: OutBuf&,
) -> bool, bool {
    let need_peer_ip = server.pipeline.enable_rate_limiter
        || server.trust_proxy_headers
        || server.pipeline.trust_proxy_headers
        || server.accept_proxy_protocol;
    if need_peer_ip {
        net::tcp_get_peer_ip(conn_fd, peer_ip);
    } else {
        let _ = peer_ip.try_set("0.0.0.0");
    }
    if server.accept_proxy_protocol && !server::is_trusted_proxy_protocol_peer(server, peer_ip[..]) {
        server::serialize_bad_request_error(server.server_name[..], out_wire);
        flush_http1_cork_buf(conn_fd, out_wire);
        return false, false;
    }
    return !server.accept_proxy_protocol, true;
}

inline fn drive_listener_proxy_preface<InBuf, OutBuf>(
    conn_fd:         i64,
    server:          server::HttpServer&,
    in_buf:          InBuf&,
    peer_ip:         u8[..64]&,
    out_wire:        OutBuf&,
    recv_timeout_ms: u32,
    proxy_verified:  bool&,
    hdr_scan_cursor: i64&,
) -> bool {
    guard !proxy_verified && in_buf.len > 0 else { return true; }
    let stripped, ok_pp = strip_required_proxy_preface(server, in_buf[..], peer_ip, out_wire);
    guard ok_pp else {
        flush_http1_cork_buf(conn_fd, out_wire);
        return false;
    }
    let pp_len = goose_core::sub_sat_i64(in_buf.len, stripped.len);
    if pp_len > 0 {
        in_buf.compact_wire_buffer(pp_len);
    }
    proxy_verified = true;
    hdr_scan_cursor = 0;
    return !try_dispatch_h2_or_invalid_preface_buf(server, conn_fd, in_buf, recv_timeout_ms);
}
