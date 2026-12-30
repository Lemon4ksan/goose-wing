// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal WebSocket upgrade handshake, SSE connection setup, and MASQUE tunnel CONNECT helpers.
// ============================================================================
// Realtime Protocol Internals (client/session/realtime_internal.goose)
// ----------------------------------------------------------------------------
//   WebSocket (RFC 6455/8441): prepare_ws_upgrade_request -> ws_perform_handshake
//     -> ws_live_{send_op,recv_op,close_op}
//   SSE: sse_perform_connect -> sse_live_{read_events,close}
//   MASQUE/WT (RFC 9298/9484): execute_masque_connect / wt_live_connect
//
// Usage:
//   let ok = client_internal::encode_masque_target_host(host, out);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.ws;
import rfc.h3_quic;
import http.request;
import http.response;
import http.headers;
import http.altsvc;
import fingerprint.profile;
import net.pool;
import net.proxy;
import net.transport;
import net.masque;
import tls.types;
import http2.framing;
import http2.hpack;
import wire.types;
import wire.h1;
import wire.h1_exchange;
import wire.h2;
import quic.endpoint;
import quic.frames;
import http3.connection;
import realtime.websocket;
import realtime.ws_handshake;
import realtime.ws_live;
import realtime.sse;
import realtime.webtransport;
import client.client;
import client.stream;
import client.response_stream;
import .verbs;
import .dns_dial_internal;
import .tls_hop_internal;
import .hop_context_internal;
import .h1_h2_internal;
import .h3_quic_internal;
import .response_stream_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

const LIVE_RT_CAP:     i64 = 8;
const LIVE_RT_MAX_GEN: u64 = 0x0000FFFFFFFFFFFF;
const LIVE_MODE_H1:    u8  = 1;
const LIVE_MODE_H2:    u8  = 2;
const LIVE_MODE_H3:    u8  = 3;

struct LiveWsSlot {
    mode:               u8                         = LIVE_MODE_H1,
    tr:                 net::Transport             = net::Transport.Disconnected,
    ws:                 realtime::WebSocketSession = realtime::new_websocket_session(true),
    conn_id:            i32                        = -1,
    h2_stream_id:       u32                        = 0,
    h2_pending_conn_wu: u32                        = 0,
    h2_pending_strm_wu: u32                        = 0,
    h2_peer_stream_win: i64                        = rfc::H2_DEFAULT_WINDOW_SIZE,
    h2_peer_eof:        bool                       = false,
    h2_hpack_slot:      i32                        = -1,
    h2_tx_broken:       bool                       = false,
    h3_slot_idx:        i64                        = -1,
    h3_slot_gen:        u64                        = 0,
    h3_stream_id:       u64                        = 0,
    timeout_ms:         u32                        = 5000,
    rx_history:         u8[..32768]                = [],
    h2_rx_buf:          u8[..65536]                = [],
    rx_buf:             u8[..65536]                = [],
}

struct LiveSseSlot {
    stream: client::ResponseStream = client::ResponseStream { .. },
}

struct LiveMasqueSlot {
    mode:               u8          = LIVE_MODE_H2,
    conn_id:            i32         = -1,
    h2_stream_id:       u32         = 0,
    h2_pending_conn_wu: u32         = 0,
    h2_pending_strm_wu: u32         = 0,
    h2_peer_stream_win: i64         = rfc::H2_DEFAULT_WINDOW_SIZE,
    h2_peer_eof:        bool        = false,
    h2_hpack_slot:      i32         = -1,
    h2_tx_broken:       bool        = false,
    h3_slot_idx:        i64         = -1,
    h3_slot_gen:        u64         = 0,
    h3_stream_id:       u64         = 0,
    timeout_ms:         u32         = 5000,
    h2_rx_buf:          u8[..65536] = [],
    rx_buf:             u8[..65536] = [],
}

struct LiveWtSlot {
    h3_slot_idx:  i64                           = -1,
    h3_slot_gen:  u64                           = 0,
    h3_stream_id: u64                           = 0,
    max_sessions: u64                           = 1,
    timeout_ms:   u32                           = 5000,
    demuxer:      realtime::WebTransportDemuxer = realtime::WebTransportDemuxer { .. },
    rx_buf:       u8[..65536]                   = [],
}

var g_live_ws_slots:     core::NestSlot<LiveWsSlot>[>..]     = [];
var g_live_ws_fs:        core::NestFreeState                 = core::NestFreeState { .. };
var g_live_sse_slots:    core::NestSlot<LiveSseSlot>[>..]    = [];
var g_live_sse_fs:       core::NestFreeState                 = core::NestFreeState { .. };
var g_live_masque_slots: core::NestSlot<LiveMasqueSlot>[>..] = [];
var g_live_masque_fs:    core::NestFreeState                 = core::NestFreeState { .. };
var g_live_wt_slots:     core::NestSlot<LiveWtSlot>[>..]     = [];
var g_live_wt_fs:        core::NestFreeState                 = core::NestFreeState { .. };

inline fn pack_live_rt_handle(h: core::NestHandle) -> u64 {
    guard h.slot_idx >= 0 && h.slot_idx < LIVE_RT_CAP &&
        h.generation > 0 && h.generation <= LIVE_RT_MAX_GEN else {
        return 0;
    }
    return ((h.slot_idx as u64) << 48) | h.generation;
}

inline fn unpack_live_rt_handle(packed: u64) -> core::NestHandle {
    let gen = packed & LIVE_RT_MAX_GEN;
    let idx = (packed >> 48) as i64;
    guard gen > 0 && idx >= 0 && idx < LIVE_RT_CAP else {
        return core::NestHandle { .. };
    }
    return core::NestHandle { slot_idx: idx, generation: gen };
}

fn normalize_realtime_url<B>(url: const u8[:], out: B&) {
    out.clear();
    let ws_rest, is_ws = url.strip_prefix_fold("ws://");
    if is_ws {
        let _ = out.try_append("http://");
        let _ = out.try_append(ws_rest);
        return;
    }
    let wss_rest, is_wss = url.strip_prefix_fold("wss://");
    if is_wss {
        let _ = out.try_append("https://");
        let _ = out.try_append(wss_rest);
        return;
    }
    let _ = out.try_append(url);
}

// Defense(ws-nonce-csprng): Generates each Sec-WebSocket-Key from CSPRNG/sim_rng, fails closed on
// RNG error, and zeroizes the 16B nonce; removing produces predictable static handshake keys.
fn prepare_ws_upgrade_request<B>(
    session:        client::Session&,
    url:            const u8[:],
    out_client_key: B&,
) -> http::Request, bool {
    var eff_url: u8[..2048] = [];
    normalize_realtime_url(url, eff_url);

    var req = http::new_request("GET", eff_url[..]);
    http::set_header(req, "Upgrade", "websocket");
    http::set_header(req, "Connection", "Upgrade");
    http::set_header(req, "Sec-WebSocket-Version", "13");

    var nonce: u8[16] = [0; 16];
    defer core::secure_zeroize_16(nonce);
    let got_rng = if core::sim_rng_is_active() {
        core::sim_rng_fill(nonce[..])
    } else {
        core::csprng_fill(nonce[..])
    };
    guard got_rng else {
        out_client_key.clear();
        return req, false;
    }
    out_client_key.clear();
    realtime::generate_websocket_key(nonce, out_client_key);
    http::set_header(req, "Sec-WebSocket-Key", out_client_key[..]);
    return req, true;
}

fn alloc_live_rt_slot<T>(
    slots: core::NestSlot<T>[>..]&,
    fs:    core::NestFreeState&,
) -> core::NestHandle, bool {
    if fs.next_gen == 0 || fs.next_gen > LIVE_RT_MAX_GEN {
        fs.next_gen = 1;
    }
    return core::nest_arena_acquire(slots, fs, LIVE_RT_CAP as i32, default<T>());
}

fn release_live_rt_slot<T>(
    slots: core::NestSlot<T>[>..]&,
    fs:    core::NestFreeState&,
    h:     core::NestHandle,
) {
    if core::nest_release(slots[..], fs, h) {
        let _ = core::nest_arena_trim(slots, fs);
    }
}

fn dial_live_stream_socket(
    session:       client::Session&,
    url_val:       const url::Url&,
    proxy_url:     const u8[:],
    proxy_chain:   const net::ProxyChain&,
    alpn_override: const u8[:],
    out_tr:        net::Transport&,
) -> http::Error {
    out_tr = net::Transport.Disconnected;
    let now_us = client::effective_clock_us(session);
    let now_sec = div_euclid(now_us, 1000000);
    let host_str = url_val.hostname();
    let eff_port = url_val.effective_port();
    guard eff_port > 0 && eff_port <= 65535 else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "dial", "invalid port");
    }
    let port_num = eff_port as u16;
    let is_https = url_val.is_secure_scheme();
    var dns_cands: net::DnsCandidate[..32] = [];
    var ech_list:  u8[..512]               = [];
    let needs_dns = proxy_chain.is_direct ||
        (proxy_chain.servers.len > 0 && proxy_chain.servers[0].scheme == net::ProxyScheme.Socks5);
    if needs_dns {
        let derr = resolve_and_validate_live_host(session, host_str, port_num, now_sec, dns_cands, ech_list);
        guard http::ok(derr) else { return derr; }
    } else if is_https {
        let ech_err = resolve_live_host_ech_only(session, host_str, now_sec, ech_list);
        guard http::ok(ech_err) else { return ech_err; }
    }
    let tmo_ms = calc_phase_timeout_ms(session.connect_timeout_ms, session.timeout_ms, 0);
    let dial_res, s_err = dial_live_tcp_or_proxy(
        session, proxy_url, proxy_chain, host_str, port_num, dns_cands[..], tmo_ms, now_sec, div_euclid(now_us, 1000),
    );
    let sock = dial_res.sock;
    guard http::ok(s_err) && sock >= 0 else { return s_err; }
    if !is_https {
        out_tr = net::Transport.Tcp { fd: sock };
        return http::Error { .. };
    }
    let tls_tmo = calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, 0);
    let tls_tr, _, t_err = establish_https_transport(
        session, sock, host_str, ech_list[..], tls_tmo, now_sec, alpn_override, port_num,
    );
    guard http::ok(t_err) else {
        net::fd_close(sock);
        return t_err;
    }
    out_tr = tls_tr;
    return http::Error { .. };
}

// Defense(ws-subproto-exact): Rejects comma-joined or case-mismatched Sec-WebSocket-Protocol
// tokens via exact has_subprotocol_token; removing violates RFC 6455 Section 4.2.2.
fn validate_ws_101_response(
    req:        const http::Request&,
    resp:       const http::Response&,
    client_key: const u8[:],
    ws_sess:    realtime::WebSocketSession&,
) -> http::Error {
    guard resp.status_code == rfc::STATUS_SWITCHING_PROTOCOLS else {
        return http::make_error(
            resp.status_code, "websocket_handshake", "server did not return 101 Switching Protocols",
        );
    }
    let upg = http::header(resp, "Upgrade");
    guard http::header_has_token(upg, "websocket") else {
        return http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "missing or invalid Upgrade header in server response",
        );
    }
    let conn = http::header(resp, "Connection");
    guard http::header_has_token(conn, "upgrade") else {
        return http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "missing Connection: Upgrade header in server response",
        );
    }
    let server_accept = http::header(resp, "Sec-WebSocket-Accept");
    guard realtime::validate_websocket_accept(client_key, server_accept) else {
        return http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "invalid Sec-WebSocket-Accept key in server response",
        );
    }
    let proto = http::header(resp, "Sec-WebSocket-Protocol");
    if proto.len > 0 {
        let req_proto = http::header(req, "Sec-WebSocket-Protocol");
        let valid_proto = req_proto.len > 0 &&
            !proto.contains_byte(',') &&
            realtime::has_subprotocol_token(req_proto, proto) &&
            ws_sess.subprotocol.try_set(proto);
        guard valid_proto else {
            return http::make_error(
                rfc::STATUS_BAD_REQUEST, "websocket_handshake", "server returned Sec-WebSocket-Protocol not offered by client",
            );
        }
    }
    let req_ext = http::header(req, "Sec-WebSocket-Extensions");
    let resp_ext = http::header(resp, "Sec-WebSocket-Extensions");
    guard req_ext.len > 0 || (resp_ext.len == 0 && !http::has_header(resp.headers, "Sec-WebSocket-Extensions")) else {
        return http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "server returned unsolicited Sec-WebSocket-Extensions",
        );
    }
    return http::Error { .. };
}

fn validate_ws_h2_h3_200_response(
    req:     const http::Request&,
    resp:    const http::Response&,
    ws_sess: realtime::WebSocketSession&,
) -> http::Error {
    guard resp.status_code >= 200 && resp.status_code < 300 else {
        return http::make_error(
            resp.status_code, "websocket_handshake", "Extended CONNECT rejected by server",
        );
    }
    let proto = http::header(resp, "Sec-WebSocket-Protocol");
    if proto.len > 0 {
        let req_proto = http::header(req, "Sec-WebSocket-Protocol");
        let valid_proto = req_proto.len > 0 &&
            !proto.contains_byte(',') &&
            realtime::has_subprotocol_token(req_proto, proto) &&
            ws_sess.subprotocol.try_set(proto);
        guard valid_proto else {
            return http::make_error(
                rfc::STATUS_BAD_REQUEST, "websocket_handshake", "server returned invalid Sec-WebSocket-Protocol",
            );
        }
    }
    return http::Error { .. };
}

fn release_h2_realtime_stream(
    session:         client::Session&,
    conn_id:         i32,
    stream_id:       u32,
    send_rst:        bool,
    h2_rx_buf:       const u8[:] = "",
    pending_conn_wu: u32         = 0,
    pending_strm_wu: u32         = 0,
) {
    guard conn_id >= 0 else { return; }
    let c_idx = session.pool.find_connection_index(conn_id);
    if c_idx >= 0 && c_idx < session.pool.conns.len {
        let conn .= session.pool.conns[c_idx];
        if send_rst && stream_id > 0 {
            send_h2_rst_cancel(conn, stream_id);
        }
        if !conn.no_new_exchanges && pending_conn_wu > 0 {
            var p_conn = pending_conn_wu;
            var p_strm = pending_strm_wu;
            if !flush_h2_realtime_window_updates(conn, stream_id, p_conn, p_strm, true) {
                conn.no_new_exchanges = true;
            }
        }
        if h2_rx_buf.len > 0 {
            let hidx = conn.hpack_slot as i32;
            let kept = if hidx >= 0 && hidx < http2::MAX_POOLED_HPACK_SLOTS {
                mux_raw_rx_append(hidx, h2_rx_buf)
            } else {
                conn.rx_buf.len == 0 && conn.rx_buf.try_set(h2_rx_buf)
            };
            guard kept else {
                let _ = session.pool.close_pooled_connection(conn_id);
                return;
            }
        }
        if conn.no_new_exchanges && conn.active_allocations <= 1 {
            let _ = session.pool.close_pooled_connection(conn_id);
            return;
        }
    }
    let now_ns = goose_core::mul_sat_i64(client::effective_clock_us(session), 1000);
    let _ = session.pool.release_connection(conn_id, now_ns);
}

fn open_h2_extended_connect_stream(
    session:   client::Session&,
    url_val:   const url::Url&,
    headers:   const http::HeaderMap&,
    protocol:  const u8[:],
    conn_id:   i32&,
    stream_id: u32&,
    out_resp:  http::Response&,
    out_rx:    u8[..65536]&,
) -> http::Error {
    conn_id = -1;
    stream_id = 0;
    out_rx.clear();
    var req = http::new_request("CONNECT", url_val.href[..]);
    http::copy_headers(headers, req.headers);
    http::set_header(req.headers, ":protocol", protocol);

    let now_us = client::effective_clock_us(session);
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    var p_url = copy(url_val);
    let prep = prepare_stream_url_and_proxy(session, req, div_euclid(now_us, 1000000), p_url, proxy_url, proxy_chain);
    guard http::ok(prep) else { return prep; }
    var sig = client::AbortSignal { .. };
    let cid, derr = acquire_stream_pooled_conn(
        session, req, p_url, proxy_url[..], proxy_chain,
        div_euclid(now_us, 1000000), div_euclid(now_us, 1000), goose_core::mul_sat_i64(now_us, 1000), sig,
    );
    guard http::ok(derr) else { return derr; }
    var committed = false;
    var release_only = true;
    defer if !committed {
        if release_only {
            release_h2_realtime_stream(session, cid, 0, false);
        } else {
            session.pool.close_pooled_connection(cid);
        }
    };

    let c_idx = session.pool.find_connection_index(cid);
    guard c_idx >= 0 && c_idx < session.pool.conns.len &&
        session.pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2 else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "connect", "peer did not negotiate HTTP/2");
    }
    let conn .= session.pool.conns[c_idx];
    let sid = conn.next_h2_stream_id;
    guard sid > 0 && sid <= rfc::H2_MAX_STREAM_ID && (sid & 1) == 1 else {
        conn.no_new_exchanges = true;
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "connect", "HTTP/2 stream ID exhausted");
    }
    let hpack_idx, is_new = net::acquire_hpack_slot_id(conn);
    guard ensure_h2_mux_slot(hpack_idx) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "connect", "HPACK slot exhausted");
    }
    if is_new {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    if !proxy_chain.is_direct {
        net::sanitize_tunnel_headers_for_origin(req.headers);
    }
    var hdr_wire: u8[..65536] = [];
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "connect", "HPACK slot exhausted");
    }
    let peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
    guard encode_h2_headers_block(
        "CONNECT", p_url, p_url.is_secure_scheme(), req.headers, hpack_enc,
        sid, false, !conn.h2_preface_sent, hdr_wire, peer_mf, shaping.h2,
    ) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "connect", "failed to encode HTTP/2 Extended CONNECT");
    }
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else {
        0
    };
    release_only = false;
    guard send_all_deadline(conn.transport, hdr_wire[..], wr_dl) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "connect", "failed to send HTTP/2 Extended CONNECT");
    }
    mark_client_h2_preface_sent(conn, hpack_idx, shaping.h2);
    let next_sid = goose_core::add_sat_u64(sid, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    let tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    var tmp_stream = client::ResponseStream { h2_stream_id: sid, read_timeout_ms: tmo, .. };
    if conn.rx_buf.len > 0 {
        guard mux_raw_rx_append(hpack_idx, conn.rx_buf[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "realtime", "h2 rx buffer overflow");
        }
        conn.rx_buf.clear();
    }
    let w_err = wait_h2_response_headers_abortable(conn, hpack_idx, tmo, sig, tmp_stream);
    guard http::ok(w_err) else { return w_err; }
    if tmp_stream.rx_buf.len > 0 {
        guard out_rx.try_set(tmp_stream.rx_buf[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "realtime", "h2 rx buffer overflow");
        }
    }
    http::reset_response(out_resp);
    out_resp.status_code = tmp_stream.status_code;
    let _ = out_resp.protocol.try_set("HTTP/2");
    http::copy_headers(tmp_stream.headers, out_resp.headers);
    conn_id = cid;
    stream_id = sid;
    committed = true;
    return http::Error { .. };
}

fn open_h3_extended_connect_stream_with_slot(
    session:      client::Session&,
    p_url:        const url::Url&,
    headers:      const http::HeaderMap&,
    protocol:     const u8[:],
    h3_idx:       i64,
    expected_gen: u64,
    slot:         H3PooledEndpointSlot&,
    slot_idx:     i64&,
    slot_gen:     u64&,
    stream_id:    u64&,
    out_resp:     http::Response&,
) -> http::Error, u64, bool, bool {
    let q_sid, ok_qs = quic::quic_endpoint_open_bidi_stream(slot.qep, slot.conn_id);
    let h_sid, ok_hs = http3::open_request_stream(slot.h3_conn);
    guard ok_qs && ok_hs && q_sid == h_sid else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "failed to open HTTP/3 Extended CONNECT stream"), 0, false, true;
    }
    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(p_url, path_buf) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "http3", "invalid request target"), q_sid, true, false;
    }
    var auth_buf: u8[..300] = [];
    url::format_outgoing_host(p_url, auth_buf);
    var hdr_wire: u8[>..] = [];
    guard http3::send_extended_connect_request(
        slot.h3_conn, q_sid, p_url.scheme(), auth_buf[..], path_buf[..],
        protocol, headers, false, hdr_wire,
    ) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "peer did not advertise Extended CONNECT"), q_sid, true, false;
    }
    let dl = wing::calc_body_deadline_ns(calc_effective_timeout_ms(session.timeout_ms, 0));
    guard h3_ep_stream_write_all(slot, q_sid, hdr_wire[..], false, dl) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "failed to send HTTP/3 Extended CONNECT"), q_sid, true, true;
    }
    loop {
        let sc, has_sc = http3::get_status_code(slot.h3_conn, q_sid);
        if has_sc && sc >= 200 {
            http::reset_response(out_resp);
            out_resp.status_code = sc;
            let _ = out_resp.protocol.try_set("HTTP/3");
            let _ = http3::copy_stream_headers(slot.h3_conn, q_sid, out_resp.headers);
            slot_idx = h3_idx;
            slot_gen = expected_gen;
            stream_id = q_sid;
            return http::Error { .. }, q_sid, false, false;
        }
        guard core::sim_now_ns() < dl && h3_ep_step_io(slot, dl, q_sid, true) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 Extended CONNECT response timeout"), q_sid, true, true;
        }
    }
}

fn open_h3_extended_connect_stream(
    session:   client::Session&,
    url_val:   const url::Url&,
    headers:   const http::HeaderMap&,
    protocol:  const u8[:],
    slot_idx:  i64&,
    slot_gen:  u64&,
    stream_id: u64&,
    out_resp:  http::Response&,
) -> http::Error {
    slot_idx = -1;
    slot_gen = 0;
    stream_id = 0;
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    var tmp_req = http::new_request("CONNECT", url_val.href[..]);
    http::copy_headers(headers, tmp_req.headers);
    var p_url = copy(url_val);
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let prep = prepare_stream_url_and_proxy(session, tmp_req, now_sec, p_url, proxy_url, proxy_chain);
    guard http::ok(prep) else { return prep; }
    guard p_url.is_secure_scheme() && proxy_chain.is_direct && proxy_url.len == 0 else {
        return http::make_error(
            rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 Extended CONNECT unavailable under proxy or non-HTTPS policy",
        );
    }

    var origin_buf: u8[..280] = [];
    guard format_url_origin(p_url, origin_buf) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "http3", "invalid origin for Extended CONNECT");
    }
    let eff_port = p_url.effective_port();
    let port_num = if eff_port > 0 && eff_port <= 65535 { eff_port as u16 } else { 443 as u16 };
    let hs_tmo = calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, 0);
    let target_h3 = http::AltSvcEndpoint { port: port_num, .. };
    let h3_idx, st = h3_begin_pooled_or_race(
        session, p_url, origin_buf[..], target_h3, now_sec, hs_tmo, 0,
        h3_hash_session_headers_isolation(session, headers, p_url.hostname()),
    );
    guard h3_idx >= 0 && h3_idx < g_h3_ep_pool.len else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 dial failed");
    }
    if st == 0 {
        let dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(hs_tmo, 1000000));
        let est, _ = h3_ep_drive_handshake_until(h3_idx, dl);
        guard est else {
            h3_ep_close_slot(h3_idx);
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 handshake failed");
        }
    }
    guard h3_idx >= 0 && h3_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[h3_idx].molt.phase == core::MoltPhase.Live else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 dial failed");
    }
    let expected_gen = g_h3_ep_pool[h3_idx].molt.generation;
    let err, q_sid, should_retire, should_close = open_h3_extended_connect_stream_with_slot(
        session, p_url, headers, protocol, h3_idx, expected_gen, g_h3_ep_pool[h3_idx].value,
        slot_idx, slot_gen, stream_id, out_resp,
    );
    if should_retire {
        retire_h3_ep_stream(h3_idx, expected_gen, q_sid);
    }
    if should_close {
        h3_ep_close_slot(h3_idx);
    }
    return err;
}

// Defense(ws-proxy-hdr-strip): Strips Proxy-Authorization, Proxy-Connection, and non-Upgrade hop-by-hop
// headers while keeping Connection: Upgrade and Upgrade: websocket for RFC 6455 handshake.
fn strip_ws_proxy_headers(headers: http::HeaderMap&) {
    var orig_headers = copy(headers);
    defer core::secure_zeroize_slice(orig_headers.raw_buf[..]);
    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);
    for read_i in orig_headers.entries.len {
        guard read_i < orig_headers.entries.len else { break; }
        let h_name = http::entry_name(orig_headers, orig_headers.entries[read_i]);
        let keep_ws = h_name.eq_ascii_fold("connection") || h_name.eq_ascii_fold("upgrade");
        let drop_proxy = h_name.eq_ascii_fold("proxy-authorization") ||
            h_name.eq_ascii_fold("proxy-connection") ||
            (!keep_ws && net::is_tunnel_hop_by_hop_header(orig_headers, h_name));
        if !drop_proxy {
            http::compact_kept_entry_into(headers, read_i, write_entry_i, new_raw);
        }
    }
    http::finish_compaction(headers, write_entry_i, new_raw);
}

fn ws_perform_handshake_h1_live(
    session:    client::Session&,
    req:        http::Request&,
    url_val:    const url::Url&,
    client_key: const u8[:],
) -> realtime::WebSocketSession, http::Response, http::Error {
    var resp = http::Response { .. };
    var ws_sess = realtime::new_websocket_session(true);
    let ls_h, ok_ls = alloc_live_rt_slot(g_live_ws_slots, g_live_ws_fs);
    guard ok_ls else {
        let err = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
        );
        return ws_sess, resp, err;
    }
    var slot_committed = false;
    defer if !slot_committed {
        release_live_rt_slot(g_live_ws_slots, g_live_ws_fs, ls_h);
    };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    var p_url = copy(url_val);
    let prep = prepare_stream_url_and_proxy(
        session, req, div_euclid(client::effective_clock_us(session), 1000000), p_url, proxy_url, proxy_chain,
    );
    guard http::ok(prep) else { return ws_sess, resp, prep; }

    var tr = net::Transport.Disconnected;
    let d_err = dial_live_stream_socket(session, p_url, proxy_url[..], proxy_chain, "http/1.1", tr);
    guard http::ok(d_err) else { return ws_sess, resp, d_err; }
    var committed = false;
    defer if !committed { tr.close(); };

    var req_wire: u8[..8192] = [];
    var wire_req = copy(req);
    defer core::secure_zeroize_slice(wire_req.headers.raw_buf[..]);
    if !proxy_chain.is_direct { strip_ws_proxy_headers(wire_req.headers); }
    guard wing::serialize_h1_request(wire_req, p_url, req_wire) else {
        let err = http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "request headers exceed capacity",
        );
        return ws_sess, resp, err;
    }
    var raw_head: u8[..8192] = [];
    var leftover: u8[>..]    = [];
    let read_tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    guard realtime::send_all_transport(tr, req_wire[..]) &&
        realtime::read_http1_head(tr, raw_head, leftover, read_tmo) else {
        let err = http::make_error(
            rfc::STATUS_BAD_GATEWAY, "websocket_handshake", "WebSocket upgrade I/O failed",
        );
        return ws_sess, resp, err;
    }
    guard wing::parse_response_headers(raw_head[..], resp) else {
        let err = http::make_error(
            rfc::STATUS_BAD_GATEWAY, "websocket_handshake", "malformed 101 response",
        );
        return ws_sess, resp, err;
    }
    let val_err = validate_ws_101_response(req, resp, client_key, ws_sess);
    guard http::ok(val_err) else { return ws_sess, resp, val_err; }

    let offered_ext = http::header(req, "Sec-WebSocket-Extensions");
    if offered_ext.len > 0 {
        var tmp_conn = realtime::WsConn { ws: ws_sess, .. };
        guard realtime::ws_negotiate_client_pmd(tmp_conn, raw_head[..], offered_ext) else {
            let err = http::make_error(
                rfc::STATUS_BAD_REQUEST, "websocket_handshake", "invalid Sec-WebSocket-Extensions negotiation",
            );
            return ws_sess, resp, err;
        }
        ws_sess = tmp_conn.ws;
    } else {
        let _, ext_cnt = realtime::find_http1_header_counted(raw_head[..], "Sec-WebSocket-Extensions");
        guard ext_cnt == 0 else {
            let err = http::make_error(
                rfc::STATUS_BAD_REQUEST, "websocket_handshake", "server returned unsolicited Sec-WebSocket-Extensions",
            );
            return ws_sess, resp, err;
        }
    }
    let hid = pack_live_rt_handle(ls_h);
    ws_sess.user_tag = hid;
    let ls_idx = core::nest_lookup(g_live_ws_slots[..], ls_h);
    guard hid > 0 && ls_idx >= 0 && ls_idx < g_live_ws_slots.len else {
        let err = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
        );
        return ws_sess, resp, err;
    }
    g_live_ws_slots[ls_idx].value = LiveWsSlot {
        mode:       LIVE_MODE_H1,
        tr:         tr,
        ws:         ws_sess,
        timeout_ms: read_tmo,
        ..
    };
    if leftover.len > 0 {
        let li = core::nest_lookup(g_live_ws_slots[..], ls_h);
        guard li >= 0 && li < g_live_ws_slots.len && g_live_ws_slots[li].value.rx_buf.try_set(leftover[..]) else {
            let err = http::make_error(
                rfc::STATUS_BAD_GATEWAY, "websocket_handshake", "leftover rx buffer overflow",
            );
            return realtime::new_websocket_session(true), resp, err;
        }
    }
    slot_committed = true;
    committed = true;
    return ws_sess, resp, http::Error { .. };
}

fn ws_perform_handshake(
    session:    client::Session&,
    req:        http::Request&,
    client_key: const u8[:],
) -> realtime::WebSocketSession, http::Response, http::Error {
    if session.mock_routes.len > 0 {
        let resp, err = client::do(session, req);
        guard http::ok(err) else {
            return realtime::new_websocket_session(true), resp, err;
        }
        var ws_sess = realtime::new_websocket_session(true);
        let v_err = validate_ws_101_response(req, resp, client_key, ws_sess);
        guard http::ok(v_err) else {
            return realtime::new_websocket_session(true), resp, v_err;
        }
        return ws_sess, resp, http::Error { .. };
    }
    let parsed, url_err = url::parse(req.url[..]);
    guard url_err == url::ParseError.None && parsed.valid else {
        return realtime::new_websocket_session(true), http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "websocket_handshake", "invalid WebSocket URL",
        );
    }
    let read_tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    if session.http3_only {
        let ls_h, ok_ls = alloc_live_rt_slot(g_live_ws_slots, g_live_ws_fs);
        guard ok_ls else {
            return realtime::new_websocket_session(true), http::Response { .. }, http::make_error(
                rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
            );
        }
        var slot_committed = false;
        defer if !slot_committed { release_live_rt_slot(g_live_ws_slots, g_live_ws_fs, ls_h); };
        var h3_slot: i64 = -1;
        var h3_gen = 0 as u64;
        var h3_sid = 0 as u64;
        var resp3 = http::Response { .. };
        let h3_err = open_h3_extended_connect_stream(
            session, parsed, req.headers, "websocket", h3_slot, h3_gen, h3_sid, resp3,
        );
        guard http::ok(h3_err) else { return realtime::new_websocket_session(true), resp3, h3_err; }
        var h3_committed = false;
        defer if !h3_committed { retire_h3_ep_stream(h3_slot, h3_gen, h3_sid); };
        var ws3 = realtime::new_websocket_session(true);
        let v3 = validate_ws_h2_h3_200_response(req, resp3, ws3);
        guard http::ok(v3) else { return realtime::new_websocket_session(true), resp3, v3; }
        let hid = pack_live_rt_handle(ls_h);
        ws3.user_tag = hid;
        let tbl_err = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
        );
        let ls_idx = core::nest_lookup(g_live_ws_slots[..], ls_h);
        guard hid > 0 && ls_idx >= 0 && ls_idx < g_live_ws_slots.len else {
            return realtime::new_websocket_session(true), resp3, tbl_err;
        }
        if h3_slot >= 0 && h3_slot < g_h3_ep_pool.len && is_live_h3_ep_slot(h3_slot, h3_gen) {
            g_h3_ep_pool[h3_slot].value.in_use = goose_core::add_sat_i64(g_h3_ep_pool[h3_slot].value.in_use, 1) as i32;
        }
        g_live_ws_slots[ls_idx].value = LiveWsSlot {
            mode:        LIVE_MODE_H3, ws: ws3,
            h3_slot_idx: h3_slot, h3_slot_gen: h3_gen, h3_stream_id: h3_sid, timeout_ms: read_tmo, ..
        };
        slot_committed = true;
        h3_committed = true;
        return ws3, resp3, http::Error { .. };
    }
    if session.http2_prior_knowledge || session.tls_alpn[..] == "h2" {
        let ls_h, ok_ls = alloc_live_rt_slot(g_live_ws_slots, g_live_ws_fs);
        guard ok_ls else {
            return realtime::new_websocket_session(true), http::Response { .. }, http::make_error(
                rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
            );
        }
        var slot_committed = false;
        defer if !slot_committed { release_live_rt_slot(g_live_ws_slots, g_live_ws_fs, ls_h); };
        var cid: i32 = -1;
        var sid: u32 = 0;
        var resp2 = http::Response { .. };
        var h2_left: u8[..65536] = [];
        let h2_err = open_h2_extended_connect_stream(
            session, parsed, req.headers, "websocket", cid, sid, resp2, h2_left,
        );
        guard http::ok(h2_err) else { return realtime::new_websocket_session(true), resp2, h2_err; }
        var ws2 = realtime::new_websocket_session(true);
        let v2 = validate_ws_h2_h3_200_response(req, resp2, ws2);
        guard http::ok(v2) else {
            release_h2_realtime_stream(session, cid, sid, true, h2_left[..]);
            return realtime::new_websocket_session(true), resp2, v2;
        }
        let hid = pack_live_rt_handle(ls_h);
        ws2.user_tag = hid;
        let tbl_err = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "websocket_handshake", "WebSocket handle table full",
        );
        let ls_idx = core::nest_lookup(g_live_ws_slots[..], ls_h);
        guard hid > 0 && ls_idx >= 0 && ls_idx < g_live_ws_slots.len else {
            release_h2_realtime_stream(session, cid, sid, true, h2_left[..]);
            return realtime::new_websocket_session(true), resp2, tbl_err;
        }
        let c_idx = session.pool.find_connection_index(cid);
        let init_win: i64 = if c_idx >= 0 && c_idx < session.pool.conns.len {
            session.pool.conns[c_idx].h2_peer_initial_window_size
        } else {
            rfc::H2_DEFAULT_WINDOW_SIZE
        };
        let init_hpack: i32 = if c_idx >= 0 && c_idx < session.pool.conns.len {
            session.pool.conns[c_idx].hpack_slot
        } else {
            -1
        };
        g_live_ws_slots[ls_idx].value = LiveWsSlot {
            mode:          LIVE_MODE_H2, ws: ws2,
            conn_id:       cid, h2_stream_id: sid, h2_peer_stream_win: init_win,
            h2_hpack_slot: init_hpack, timeout_ms: read_tmo, h2_rx_buf: copy(h2_left), ..
        };
        slot_committed = true;
        return ws2, resp2, http::Error { .. };
    }
    return ws_perform_handshake_h1_live(session, req, parsed, client_key);
}

// Defense(h2-rt-win-sync): Applies SETTINGS_INITIAL_WINDOW_SIZE delta to active stream once
// and to sibling WS/MASQUE H2 slots sharing both conn_id and global hpack_idx (RFC 9113 §6.9.2).
fn apply_h2_rt_initial_window_delta(
    conn_id:          i32,
    hpack_idx:        i32,
    active_stream_id: u32,
    delta:            i64,
    peer_strm_win:    i64&,
) -> bool {
    let next_active = goose_core::add_sat_i64(peer_strm_win, delta);
    guard next_active <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    peer_strm_win = next_active;
    guard hpack_idx >= 0 else { return true; }
    for &ws_slot in g_live_ws_slots {
        let is_sibling = ws_slot.molt.phase == core::MoltPhase.Live &&
            ws_slot.value.mode == LIVE_MODE_H2 &&
            ws_slot.value.conn_id == conn_id &&
            ws_slot.value.h2_hpack_slot == hpack_idx &&
            ws_slot.value.h2_stream_id != active_stream_id;
        guard is_sibling else { continue; }
        let cur = ws_slot.value.h2_peer_stream_win;
        guard delta <= 0 || cur <= rfc::H2_MAX_WINDOW_SIZE - delta else { return false; }
        let next_w = if delta < 0 && cur < goose_core::I64_MIN - delta {
            goose_core::I64_MIN
        } else {
            cur + delta
        };
        guard next_w <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        ws_slot.value.h2_peer_stream_win = next_w;
    }
    for &m_slot in g_live_masque_slots {
        let is_sibling = m_slot.molt.phase == core::MoltPhase.Live &&
            m_slot.value.mode == LIVE_MODE_H2 &&
            m_slot.value.conn_id == conn_id &&
            m_slot.value.h2_hpack_slot == hpack_idx &&
            m_slot.value.h2_stream_id != active_stream_id;
        guard is_sibling else { continue; }
        let cur = m_slot.value.h2_peer_stream_win;
        guard delta <= 0 || cur <= rfc::H2_MAX_WINDOW_SIZE - delta else { return false; }
        let next_w = if delta < 0 && cur < goose_core::I64_MIN - delta {
            goose_core::I64_MIN
        } else {
            cur + delta
        };
        guard next_w <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        m_slot.value.h2_peer_stream_win = next_w;
    }
    return true;
}

inline fn apply_h2_rt_queued_win(
    conn:          net::PooledConnection&,
    hpack_idx:     i32,
    stream_id:     u32,
    peer_strm_win: i64&,
) -> bool {
    let q_wu = mux_take_stream_window(hpack_idx, stream_id);
    guard q_wu > 0 else { return true; }
    let next_sw = goose_core::add_sat_i64(peer_strm_win, q_wu);
    guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else {
        conn.no_new_exchanges = true;
        return false;
    }
    peer_strm_win = next_sw;
    return true;
}

fn pump_h2_realtime_send_window<B>(
    conn:          net::PooledConnection&,
    hpack_idx:     i32,
    stream_id:     u32,
    timeout_ms:    u32,
    deadline_ns:   i64,
    h2_rx_buf:     u8[..65536]&,
    pending_conn:  u32&,
    pending_strm:  u32&,
    peer_strm_win: i64&,
    peer_eof:      bool&,
    rx_data_out:   B&,
) -> bool {
    guard !peer_eof else { return false; }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    var tmp_s = client::ResponseStream { h2_stream_id: stream_id, read_timeout_ms: timeout_ms, .. };
    defer if tmp_s.h2_saw_goaway || tmp_s.h2_retire_conn {
        conn.no_new_exchanges = true;
    };
    defer if tmp_s.rx_buf.len > 0 {
        if !h2_rx_buf.try_set(tmp_s.rx_buf[..]) {
            conn.no_new_exchanges = true;
        }
    };
    if h2_rx_buf.len > 0 {
        guard tmp_s.rx_buf.try_append(h2_rx_buf[..]) else { return false; }
        h2_rx_buf.clear();
    }
    if conn.rx_buf.len > 0 {
        guard mux_raw_rx_append(hpack_idx, conn.rx_buf[..]) else { return false; }
        conn.rx_buf.clear();
    }
    var sig = client::AbortSignal { .. };
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..32768] = [];
    while !peer_eof {
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(deadline_ns, timeout_ms);
        guard ok_tmo else { return false; }
        let ok_f, _ = read_h2_frame_abortable(
            conn, tmp_s, step_tmo, sig, hdr, pay, deadline_ns, H2FrameReadMode.MuxWithQueued,
        );
        guard ok_f else { return false; }
        let step = step_h2_realtime_frame(
            conn, hpack_idx, hpack_enc, stream_id, hdr, pay[..], tmp_s,
            pending_conn, pending_strm, peer_strm_win, peer_eof, rx_data_out,
        );
        guard step >= 0 else { return false; }
        guard apply_h2_rt_queued_win(conn, hpack_idx, stream_id, peer_strm_win) else { return false; }
        if conn.h2_peer_conn_send_window > 0 && peer_strm_win > 0 {
            return true;
        }
    }
    return false;
}

// Defense(h2-rt-partial-tx): Aborts a truncated H2 WS/MASQUE message permanently once any chunk
// has already hit the wire (off > 0); failures at off == 0 stay retryable.
inline fn fail_h2_rt_partial_tx(
    conn:      net::PooledConnection&,
    stream_id: u32,
    off:       i64,
    tx_broken: bool&,
) -> bool {
    if off > 0 {
        tx_broken = true;
        send_h2_rst_cancel(conn, stream_id);
    }
    return false;
}

// Defense(h2-rt-flow-ctrl): Sends DATA in chunks bounded by peer send windows and live
// g_h2_mux_peer_max_frame (capped at 65520 B), pumping incoming H2 frames when either window <= 0
// while preserving received peer DATA bytes into rx_data_out.
fn send_h2_realtime_data_frames<B>(
    conn:          net::PooledConnection&,
    stream_id:     u32,
    timeout_ms:    u32,
    h2_rx_buf:     u8[..65536]&,
    pending_conn:  u32&,
    pending_strm:  u32&,
    peer_strm_win: i64&,
    peer_eof:      bool&,
    tx_broken:     bool&,
    rx_data_out:   B&,
    data:          const u8[:],
) -> bool {
    guard !tx_broken else { return false; }
    guard data.len > 0 else { return true; }
    let hidx = conn.hpack_slot as i64;
    guard hidx >= 0 && hidx < g_h2_mux_peer_max_frame.len && hidx < http2::MAX_POOLED_HPACK_SLOTS else {
        return false;
    }
    let hpack_idx = hidx as i32;
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    let data_n = data.len;
    var frame: u8[..65536] = [];
    var off:   i64         = 0;
    while off >= 0 && off < data_n {
        if conn.h2_peer_conn_send_window <= 0 || peer_strm_win <= 0 {
            guard apply_h2_rt_queued_win(conn, hpack_idx, stream_id, peer_strm_win) else {
                return fail_h2_rt_partial_tx(conn, stream_id, off, tx_broken);
            }
        }
        if conn.h2_peer_conn_send_window <= 0 || peer_strm_win <= 0 {
            guard pump_h2_realtime_send_window(
                conn, hpack_idx, stream_id, timeout_ms, deadline_ns, h2_rx_buf,
                pending_conn, pending_strm, peer_strm_win, peer_eof, rx_data_out,
            ) else {
                return fail_h2_rt_partial_tx(conn, stream_id, off, tx_broken);
            }
        }
        guard hidx >= 0 && hidx < g_h2_mux_peer_max_frame.len else {
            return fail_h2_rt_partial_tx(conn, stream_id, off, tx_broken);
        }
        let max_f = g_h2_mux_peer_max_frame[hidx] as i64;
        let max_frame_capped = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 65520);
        let avail_win = min(conn.h2_peer_conn_send_window, peer_strm_win);
        let take = min(min(data_n - off, max_frame_capped), avail_win);
        let end_off = off + take;
        guard take > 0 && end_off >= off && end_off <= data_n else {
            return fail_h2_rt_partial_tx(conn, stream_id, off, tx_broken);
        }
        frame.clear();
        guard wire::encode_data_frame(stream_id, data[off..end_off], false, frame) else {
            return fail_h2_rt_partial_tx(conn, stream_id, off, tx_broken);
        }
        guard wing::send_all(conn.transport, frame[..]) else {
            conn.no_new_exchanges = true;
            tx_broken = true;
            return false;
        }
        conn.h2_peer_conn_send_window -= take;
        peer_strm_win -= take;
        off = end_off;
    }
    return true;
}

fn send_raw_on_live_ws(session: client::Session&, slot: LiveWsSlot&, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    if slot.mode == LIVE_MODE_H1 {
        return realtime::send_all_transport(slot.tr, data);
    }
    if slot.mode == LIVE_MODE_H2 {
        let c_idx = session.pool.find_connection_index(slot.conn_id);
        guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
        return send_h2_realtime_data_frames(
            session.pool.conns[c_idx], slot.h2_stream_id, slot.timeout_ms, slot.h2_rx_buf,
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu, slot.h2_peer_stream_win,
            slot.h2_peer_eof, slot.h2_tx_broken, slot.rx_buf, data,
        );
    }
    let h3i = slot.h3_slot_idx;
    guard h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) else {
        return false;
    }
    let h3_slot .= g_h3_ep_pool[h3i].value;
    var wire_out: u8[>..] = [];
    let dl = wing::calc_body_deadline_ns(slot.timeout_ms);
    return http3::send_request_data(h3_slot.h3_conn, slot.h3_stream_id, data, false, wire_out) &&
        h3_ep_stream_write_all(h3_slot, slot.h3_stream_id, wire_out[..], false, dl);
}

fn step_h2_realtime_frame<B>(
    conn:          net::PooledConnection&,
    hpack_idx:     i32,
    hpack_enc:     http2::DynamicTable&,
    stream_id:     u32,
    hdr:           const http2::FrameHeader&,
    pay:           const u8[:],
    tmp_s:         client::ResponseStream&,
    pending_conn:  u32&,
    pending_strm:  u32&,
    peer_strm_win: i64&,
    peer_eof:      bool&,
    out_data:      B&,
) -> i32 {
    if hdr.stream_id == 0 {
        let old_init = conn.h2_peer_initial_window_size;
        let ok_ctrl = handle_h2_stream_control_frame(hdr, pay, conn, hpack_enc, tmp_s);
        if ok_ctrl && hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 &&
            conn.h2_peer_initial_window_size != old_init {
            let delta = (conn.h2_peer_initial_window_size as i64) - old_init;
            guard apply_h2_rt_initial_window_delta(conn.conn_id, hpack_idx, stream_id, delta, peer_strm_win) else {
                conn.no_new_exchanges = true;
                return -1;
            }
        }
        if !ok_ctrl || tmp_s.h2_saw_goaway || tmp_s.h2_retire_conn {
            conn.no_new_exchanges = true;
        }
        guard ok_ctrl && !tmp_s.h2_saw_goaway else {
            return -1;
        }
        return 0;
    }
    if hdr.stream_id != stream_id {
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
            let is_valid_other = (hdr.stream_id & 1) == 1 && hdr.stream_id < conn.next_h2_stream_id;
            guard is_valid_other && pay.len == 4 else { conn.no_new_exchanges = true; return -1; }
            let inc = (goose_core::read_be_u32(pay, 0) & rfc::H2_MAX_STREAM_ID) as i64;
            guard inc > 0 else { conn.no_new_exchanges = true; return -1; }
            mux_add_stream_window(hpack_idx, hdr.stream_id, inc);
            return 0;
        }
        if should_mux_queue_other_stream_frame(conn, hdr) {
            guard mux_queue_other_stream_frame(hpack_idx, hdr, pay) else {
                conn.no_new_exchanges = true;
                return -1;
            }
        }
        return 0;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard pay.len == 4 else { conn.no_new_exchanges = true; return -1; }
        let inc = (goose_core::read_be_u32(pay, 0) & rfc::H2_MAX_STREAM_ID) as i64;
        let next_sw = goose_core::add_sat_i64(peer_strm_win, inc);
        guard inc > 0 && next_sw <= rfc::H2_MAX_WINDOW_SIZE else {
            conn.no_new_exchanges = true;
            return -1;
        }
        peer_strm_win = next_sw;
        return 0;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM { return -1; }
    guard hdr.frame_type == rfc::H2_FRAME_DATA else { return 0; }
    let d_slice, ok_d = strip_h2_data_payload(hdr.flags, pay);
    let is_end = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard ok_d else { conn.no_new_exchanges = true; return -1; }
    if hdr.length > 0 {
        pending_conn = goose_core::add_sat_u32(pending_conn, hdr.length);
        pending_strm = goose_core::add_sat_u32(pending_strm, hdr.length);
        guard flush_h2_realtime_window_updates(conn, stream_id, pending_conn, pending_strm, is_end) else {
            conn.no_new_exchanges = true;
            return -1;
        }
    }
    if d_slice.len > 0 {
        guard out_data.try_append(d_slice) else { conn.no_new_exchanges = true; return -1; }
    }
    if is_end { peer_eof = true; }
    return if d_slice.len > 0 { 1 } else if is_end { -1 } else { 0 };
}

fn recv_h2_realtime_chunk<B>(
    session:       client::Session&,
    conn_id:       i32,
    stream_id:     u32,
    timeout_ms:    u32,
    h2_rx_buf:     u8[..65536]&,
    pending_conn:  u32&,
    pending_strm:  u32&,
    peer_strm_win: i64&,
    peer_eof:      bool&,
    out_data:      B&,
) -> bool {
    guard !peer_eof else { return false; }
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    let hpack_idx, _ = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS else { return false; }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);

    var tmp_s = client::ResponseStream { h2_stream_id: stream_id, read_timeout_ms: timeout_ms, .. };
    defer if tmp_s.h2_saw_goaway || tmp_s.h2_retire_conn {
        conn.no_new_exchanges = true;
    };
    if h2_rx_buf.len > 0 {
        guard tmp_s.rx_buf.try_append(h2_rx_buf[..]) else { return false; }
        h2_rx_buf.clear();
    }
    if conn.rx_buf.len > 0 {
        guard mux_raw_rx_append(hpack_idx, conn.rx_buf[..]) else { return false; }
        conn.rx_buf.clear();
    }

    var sig = client::AbortSignal { .. };
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..32768] = [];
    var got_data = false;
    for _ in 64 {
        let ok_f, _ = read_h2_frame_abortable(
            conn, tmp_s, timeout_ms, sig, hdr, pay, 0, H2FrameReadMode.MuxWithQueued,
        );
        guard ok_f else { break; }
        let step = step_h2_realtime_frame(
            conn, hpack_idx, hpack_enc, stream_id, hdr, pay[..], tmp_s,
            pending_conn, pending_strm, peer_strm_win, peer_eof, out_data,
        );
        if step < 0 { break; }
        if step > 0 { got_data = true; break; }
    }
    if tmp_s.rx_buf.len > 0 {
        guard h2_rx_buf.try_set(tmp_s.rx_buf[..]) else { return false; }
    }
    return got_data;
}

fn recv_more_on_live_ws(
    session:         client::Session&,
    slot:            LiveWsSlot&,
    deadline_ns:     i64,
    step_timeout_ms: u32,
) -> bool {
    var scratch: u8[4096] = [0; 4096];
    if slot.mode == LIVE_MODE_H1 {
        let n = slot.tr.recv_slice(scratch[..], step_timeout_ms);
        guard n > 0 && n <= scratch.len else { return false; }
        return slot.rx_buf.try_append(scratch[..n]);
    }
    if slot.mode == LIVE_MODE_H2 {
        return recv_h2_realtime_chunk(
            session, slot.conn_id, slot.h2_stream_id, step_timeout_ms, slot.h2_rx_buf,
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu, slot.h2_peer_stream_win,
            slot.h2_peer_eof, slot.rx_buf,
        );
    }
    let h3i = slot.h3_slot_idx;
    guard h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) else {
        return false;
    }
    let h3_slot .= g_h3_ep_pool[h3i].value;
    guard h3_ep_step_io(h3_slot, deadline_ns, slot.h3_stream_id, true) else { return false; }
    var out_b: u8[>..] = [];
    let added = http3::drain_response_body(h3_slot.h3_conn, slot.h3_stream_id, out_b);
    guard added >= 0 else { return false; }
    if added > 0 { return slot.rx_buf.try_append(out_b[..]); }
    let _, has_budget = wing::next_body_step_timeout_ms(deadline_ns, slot.timeout_ms);
    return has_budget;
}

fn ws_live_send_op(
    session: client::Session&,
    ws_sess: realtime::WebSocketSession&,
    opcode:  u8,
    payload: const u8[:],
) -> bool {
    let idx = core::nest_lookup(g_live_ws_slots[..], unpack_live_rt_handle(ws_sess.user_tag));
    guard idx >= 0 && idx < g_live_ws_slots.len else { return false; }
    let slot .= g_live_ws_slots[idx].value;
    guard !slot.h2_tx_broken else { return false; }
    if opcode == rfc::WS_OPCODE_TEXT {
        guard payload.validate_utf8() else { return false; }
    }
    let prev_buffered = slot.ws.buffered_amount;
    let prev_backpressured = slot.ws.is_backpressured;
    var wire_out: u8[>..] = [];
    let st = if opcode == rfc::WS_OPCODE_TEXT {
        realtime::send_text_with_status(slot.ws, payload, wire_out, slot.ws.permessage_deflate)
    } else {
        realtime::send_binary_with_status(slot.ws, payload, wire_out, slot.ws.permessage_deflate)
    };
    guard st != realtime::WsSendStatus.Dropped && st != realtime::WsSendStatus.Closed else {
        ws_sess = slot.ws;
        return false;
    }
    let ok_send = send_raw_on_live_ws(session, slot, wire_out[..]);
    if ok_send {
        let _ = realtime::notify_drained(slot.ws, wire_out.len as u64);
    } else {
        slot.ws.buffered_amount = prev_buffered;
        slot.ws.is_backpressured = prev_backpressured;
        if slot.h2_tx_broken {
            slot.ws.is_closed = true;
        }
    }
    ws_sess = slot.ws;
    return ok_send;
}

fn step_ws_rx_frame(
    session:     client::Session&,
    slot:        LiveWsSlot&,
    ws_sess:     realtime::WebSocketSession&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
) -> bool, bool {
    var view = realtime::WsMessageView { .. };
    var reply: u8[..256] = [];
    let consumed, handled = realtime::consume_frame_view(slot.ws, slot.rx_buf[..], view, reply);
    if reply.len > 0 {
        let _ = send_raw_on_live_ws(session, slot, reply[..]);
    }
    guard handled && consumed > 0 else { return false, false; }

    let is_data = realtime::is_ws_data_message(view);
    var pmd_ok = true;
    if is_data {
        out_opcode = view.opcode;
        if view.is_compressed {
            var pmd_comp:  u8[>..]   = [];
            var pmd_plain: u8[>..]   = [];
            var pmd_reply: u8[..256] = [];
            pmd_ok = realtime::inflate_ws_pmd_payload(
                slot.ws, slot.rx_history, view, pmd_comp, pmd_plain, out_payload, pmd_reply,
            );
            if pmd_reply.len > 0 {
                let _ = send_raw_on_live_ws(session, slot, pmd_reply[..]);
            }
        } else {
            out_payload.append(view.payload);
        }
    }
    slot.rx_buf.compact_wire_buffer(consumed);
    ws_sess = slot.ws;
    guard pmd_ok else { return true, false; }
    if slot.ws.is_closed {
        return true, is_data;
    }
    if is_data { return true, true; }
    return false, true;
}

fn ws_live_recv_op(
    session:     client::Session&,
    ws_sess:     realtime::WebSocketSession&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
) -> bool {
    out_payload.clear();
    let idx = core::nest_lookup(g_live_ws_slots[..], unpack_live_rt_handle(ws_sess.user_tag));
    guard idx >= 0 && idx < g_live_ws_slots.len else { return false; }
    let slot .= g_live_ws_slots[idx].value;
    // Defense(ws-recv-bounds): Enforce overall deadline and control/fragment caps matching
    // realtime::ws_recv_frame so H3 epoll timeouts and ping floods cannot spin indefinitely.
    let deadline_ns = wing::calc_body_deadline_ns(slot.timeout_ms);
    let max_ctrl = realtime::WS_LIVE_MAX_CTRL_FRAMES as i64;
    let max_frag = realtime::WS_LIVE_MAX_FRAG_FRAMES as i64;
    var ctrl_frames: i64 = 0;
    var frag_frames: i64 = 0;
    loop {
        let rem_ms, has_budget = wing::next_body_step_timeout_ms(deadline_ns, slot.timeout_ms);
        guard has_budget else { return false; }
        if slot.rx_buf.len >= 2 {
            let first_opcode = slot.rx_buf[0] & 0x0F;
            let ready, ok_frame = step_ws_rx_frame(session, slot, ws_sess, out_opcode, out_payload);
            if ready { return ok_frame; }
            let is_frag = ok_frame && !rfc::is_ws_control_opcode(first_opcode) && slot.ws.frag_opcode != 0;
            if is_frag {
                frag_frames += 1;
                guard frag_frames < max_frag else { return false; }
                continue;
            }
            if ok_frame {
                ctrl_frames += 1;
                guard ctrl_frames < max_ctrl else { return false; }
                continue;
            }
        }
        guard recv_more_on_live_ws(session, slot, deadline_ns, rem_ms) else { return false; }
    }
}

fn ws_live_close_op(
    session: client::Session&,
    ws_sess: realtime::WebSocketSession&,
    code:    u16,
    reason:  const u8[:],
) {
    let h = unpack_live_rt_handle(ws_sess.user_tag);
    let idx = core::nest_lookup(g_live_ws_slots[..], h);
    guard idx >= 0 && idx < g_live_ws_slots.len else { return; }
    let slot .= g_live_ws_slots[idx].value;
    var close_wire: u8[..256] = [];
    realtime::close(slot.ws, code, reason, close_wire);
    if close_wire.len > 0 {
        let _ = send_raw_on_live_ws(session, slot, close_wire[..]);
    }
    if slot.mode == LIVE_MODE_H1 {
        slot.tr.close();
    } else if slot.mode == LIVE_MODE_H2 && slot.conn_id >= 0 {
        release_h2_realtime_stream(
            session, slot.conn_id, slot.h2_stream_id, true, slot.h2_rx_buf[..],
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu,
        );
        slot.h2_pending_conn_wu = 0;
        slot.h2_pending_strm_wu = 0;
    } else if slot.mode == LIVE_MODE_H3 {
        let h3i = slot.h3_slot_idx;
        if h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) {
            if g_h3_ep_pool[h3i].value.in_use > 0 {
                g_h3_ep_pool[h3i].value.in_use -= 1;
            }
            retire_h3_ep_stream(h3i, slot.h3_slot_gen, slot.h3_stream_id);
        }
    }
    ws_sess = slot.ws;
    ws_sess.is_closed = true;
    ws_sess.user_tag = 0;
    release_live_rt_slot(g_live_ws_slots, g_live_ws_fs, h);
}

fn sse_perform_connect(
    session: client::Session&,
    sub:     const realtime::SseSubscription&,
    req:     http::Request&,
) -> realtime::SseSubscription, http::Response, http::Error {
    var eff_sub = sub;
    if session.mock_routes.len == 0 {
        let ls_h, ok_ls = alloc_live_rt_slot(g_live_sse_slots, g_live_sse_fs);
        guard ok_ls else {
            return eff_sub, http::Response { .. }, http::make_error(
                rfc::STATUS_SERVICE_UNAVAILABLE, "sse_connect", "SSE handle table full",
            );
        }
        var slot_committed = false;
        defer if !slot_committed {
            release_live_rt_slot(g_live_sse_slots, g_live_sse_fs, ls_h);
        };
        var sig = client::AbortSignal { .. };
        var stream = client::ResponseStream { .. };
        let open_err = open_stream_with_pipeline(session, req, sig, stream);
        var resp = http::Response { .. };
        resp.status_code = stream.status_code;
        resp.protocol = copy(stream.protocol);
        resp.effective_url = copy(stream.effective_url);
        resp.headers = copy(stream.headers);
        guard http::ok(open_err) else { return eff_sub, resp, open_err; }
        guard resp.status_code == rfc::STATUS_OK else {
            client::close_response_stream(session, stream);
            return eff_sub, resp, http::make_error(
                resp.status_code, "sse_connect", "server returned non-200 status for SSE stream",
            );
        }
        let ct = http::header(resp, "Content-Type");
        guard client::is_sse_content_type(ct) else {
            client::close_response_stream(session, stream);
            return eff_sub, resp, http::make_error(
                rfc::STATUS_UNSUPPORTED_MEDIA_TYPE, "sse_connect", "server response is not text/event-stream",
            );
        }
        let hid = pack_live_rt_handle(ls_h);
        eff_sub.handle_id = hid;
        eff_sub.connected = true;
        let ls_idx = core::nest_lookup(g_live_sse_slots[..], ls_h);
        guard hid > 0 && ls_idx >= 0 && ls_idx < g_live_sse_slots.len else {
            client::close_response_stream(session, stream);
            return eff_sub, resp, http::make_error(
                rfc::STATUS_SERVICE_UNAVAILABLE, "sse_connect", "SSE handle table full",
            );
        }
        g_live_sse_slots[ls_idx].value = LiveSseSlot { stream: copy(stream) };
        slot_committed = true;
        return eff_sub, resp, http::Error { .. };
    }

    let resp, err = client::do(session, req);
    guard http::ok(err) else { return eff_sub, resp, err; }
    guard resp.status_code == rfc::STATUS_OK else {
        return eff_sub, resp, http::make_error(
            resp.status_code, "sse_connect", "server returned non-200 status for SSE stream",
        );
    }
    let ct = http::header(resp, "Content-Type");
    guard client::is_sse_content_type(ct) else {
        return eff_sub, resp, http::make_error(
            rfc::STATUS_UNSUPPORTED_MEDIA_TYPE, "sse_connect", "server response is not text/event-stream",
        );
    }
    eff_sub.connected = true;
    return eff_sub, resp, http::Error { .. };
}

fn sse_live_read_events<E>(
    session:    client::Session&,
    sub:        realtime::SseSubscription&,
    out_events: E&,
) -> bool {
    let h = unpack_live_rt_handle(sub.handle_id);
    let idx = core::nest_lookup(g_live_sse_slots[..], h);
    guard idx >= 0 && idx < g_live_sse_slots.len else { return false; }
    let slot .= g_live_sse_slots[idx].value;
    var buf: u8[8192] = [0; 8192];
    var sig = client::AbortSignal { .. };
    let init_len = out_events.len;
    loop {
        let n, st = client::read_response_stream_chunk(session, slot.stream, buf[..], sig);
        if st == client::ResponseStreamReadStatus.Data && n > 0 && n <= buf.len {
            realtime::consume(sub, buf[..n], out_events);
            if out_events.len > init_len { return true; }
            continue;
        }
        if st == client::ResponseStreamReadStatus.Eof {
            sub.connected = false;
            release_live_rt_slot(g_live_sse_slots, g_live_sse_fs, h);
            return out_events.len > init_len;
        }
        return out_events.len > init_len;
    }
}

fn sse_live_close(session: client::Session&, sub: realtime::SseSubscription&) {
    let h = unpack_live_rt_handle(sub.handle_id);
    let idx = core::nest_lookup(g_live_sse_slots[..], h);
    guard idx >= 0 && idx < g_live_sse_slots.len else { return; }
    client::close_response_stream(session, g_live_sse_slots[idx].value.stream);
    release_live_rt_slot(g_live_sse_slots, g_live_sse_fs, h);
    sub.connected = false;
    sub.handle_id = 0;
}

inline fn is_masque_reg_name_char(b: u8) -> bool {
    return goose_core::is_uri_unreserved(b) ||
           b == '!' || b == '$' || b == '&' || b == '\'' ||
           b == '(' || b == ')' || b == '*' || b == '+' ||
           b == ',' || b == ';' || b == '=';
}

inline fn append_masque_ipv6_encoded<B>(v6_raw: const u8[:], out: B&) -> bool {
    var comp_v6: u8[..64] = [];
    guard url::parse_and_compress_ipv6(v6_raw, comp_v6) else { return false; }
    for b in v6_raw {
        let ok_b = if b == ':' { out.try_append("%3A") } else { out.try_push(b) };
        guard ok_b else { return false; }
    }
    return true;
}

// Normalizes a MASQUE target host by stripping IPv6 brackets and percent-encoding ':' as '%3A' (RFC 9298 Section 2).
//
// Example:
//   target_host = "[2001:db8::1]"
//   returns: out = "2001%3Adb8%3A%3A1", ok = true
// Defense(masque-ipv6-encode): Strips IPv6 brackets, validates syntax, rejects zone IDs, and
// encodes ':' as %3A per RFC 9298 Section 2; removing emits unencoded IPv6 literals rejected by
// proxies.
fn encode_masque_target_host<B>(target_host: const u8[:], out: B&) -> bool {
    guard target_host.len > 0 && !target_host.contains_byte('%') else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();

    if goose_core::starts_with(target_host, "[") || goose_core::ends_with(target_host, "]") {
        let after_l, ok_l = target_host.strip_prefix("[");
        let inner, ok_r = after_l.strip_suffix("]");
        guard ok_l && ok_r && inner.len >= 2 && append_masque_ipv6_encoded(inner, out) else {
            return false;
        }
        committed = true;
        return true;
    }

    if target_host.contains_byte(':') {
        guard append_masque_ipv6_encoded(target_host, out) else { return false; }
        committed = true;
        return true;
    }

    for b in target_host {
        guard is_masque_reg_name_char(b) else { return false; }
    }
    guard out.try_set(target_host) else { return false; }
    committed = true;
    return true;
}

fn execute_masque_connect_live(
    session:    client::Session&,
    tunnel:     net::MasqueTunnelSession&,
    full_url:   const u8[:],
    req:        const http::Request&,
    reject_msg: const u8[:],
) -> net::MasqueTunnelSession, http::Response, http::Error {
    let parsed, url_err = url::parse(full_url);
    guard url_err == url::ParseError.None && parsed.valid else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "masque", "invalid proxy URL",
        );
    }
    let m_h, ok_m = alloc_live_rt_slot(g_live_masque_slots, g_live_masque_fs);
    guard ok_m else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, http::Response { .. }, http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "masque", "MASQUE handle table full",
        );
    }
    var slot_committed = false;
    defer if !slot_committed {
        release_live_rt_slot(g_live_masque_slots, g_live_masque_fs, m_h);
    };
    let proto_name: const u8[:] = if tunnel.config.mode == net::MasqueProtocolMode.ConnectIp {
        "connect-ip"
    } else {
        "connect-udp"
    };
    let tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    if session.http3_only || (session.enable_protocol_racing && parsed.is_secure_scheme()) {
        var h3_slot: i64 = -1;
        var h3_gen = 0 as u64;
        var h3_sid = 0 as u64;
        var resp3 = http::Response { .. };
        let e3 = open_h3_extended_connect_stream(
            session, parsed, req.headers, proto_name, h3_slot, h3_gen, h3_sid, resp3,
        );
        let ok_caps = net::is_capsule_protocol_negotiated(http::header(resp3, "capsule-protocol"));
        if http::ok(e3) && http::is_success(resp3) && ok_caps {
            let hid = pack_live_rt_handle(m_h);
            tunnel.stream_id = hid;
            tunnel.state = net::MasqueTunnelState.Established;
            let tbl_err = http::make_error(rfc::STATUS_SERVICE_UNAVAILABLE, "masque", "MASQUE handle table full");
            let m_idx = core::nest_lookup(g_live_masque_slots[..], m_h);
            guard hid > 0 && m_idx >= 0 && m_idx < g_live_masque_slots.len else {
                retire_h3_ep_stream(h3_slot, h3_gen, h3_sid);
                tunnel.state = net::MasqueTunnelState.Failed;
                return tunnel, resp3, tbl_err;
            }
            if h3_slot >= 0 && h3_slot < g_h3_ep_pool.len && is_live_h3_ep_slot(h3_slot, h3_gen) {
                let cur_in_use = g_h3_ep_pool[h3_slot].value.in_use;
                g_h3_ep_pool[h3_slot].value.in_use = goose_core::add_sat_i64(cur_in_use, 1) as i32;
            }
            g_live_masque_slots[m_idx].value = LiveMasqueSlot {
                mode:        LIVE_MODE_H3,
                h3_slot_idx: h3_slot, h3_slot_gen: h3_gen, h3_stream_id: h3_sid, timeout_ms: tmo, ..
            };
            slot_committed = true;
            return tunnel, resp3, http::Error { .. };
        }
        if http::ok(e3) {
            retire_h3_ep_stream(h3_slot, h3_gen, h3_sid);
        }
        if session.http3_only {
            tunnel.state = net::MasqueTunnelState.Failed;
            let err3 = if !http::ok(e3) { e3 } else { http::make_error(resp3.status_code, "masque", reject_msg) };
            return tunnel, resp3, err3;
        }
    }
    var cid: i32 = -1;
    var sid: u32 = 0;
    var resp2 = http::Response { .. };
    var h2_left: u8[..65536] = [];
    let e2 = open_h2_extended_connect_stream(session, parsed, req.headers, proto_name, cid, sid, resp2, h2_left);
    guard http::ok(e2) else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, resp2, e2;
    }
    guard http::is_success(resp2) else {
        release_h2_realtime_stream(session, cid, sid, true, h2_left[..]);
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, resp2, http::make_error(resp2.status_code, "masque", reject_msg);
    }
    guard net::is_capsule_protocol_negotiated(http::header(resp2, "capsule-protocol")) else {
        release_h2_realtime_stream(session, cid, sid, true, h2_left[..]);
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, resp2, http::make_error(
            rfc::STATUS_BAD_GATEWAY, "masque", "proxy missing required Capsule-Protocol: ?1 header",
        );
    }
    let hid = pack_live_rt_handle(m_h);
    tunnel.stream_id = hid;
    tunnel.state = net::MasqueTunnelState.Established;
    let m_idx = core::nest_lookup(g_live_masque_slots[..], m_h);
    guard hid > 0 && m_idx >= 0 && m_idx < g_live_masque_slots.len else {
        release_h2_realtime_stream(session, cid, sid, true, h2_left[..]);
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, resp2, http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "masque", "MASQUE handle table full",
        );
    }
    let c_idx = session.pool.find_connection_index(cid);
    let init_win: i64 = if c_idx >= 0 && c_idx < session.pool.conns.len {
        session.pool.conns[c_idx].h2_peer_initial_window_size
    } else {
        rfc::H2_DEFAULT_WINDOW_SIZE
    };
    let init_hpack: i32 = if c_idx >= 0 && c_idx < session.pool.conns.len {
        session.pool.conns[c_idx].hpack_slot
    } else {
        -1
    };
    g_live_masque_slots[m_idx].value = LiveMasqueSlot {
        mode:               LIVE_MODE_H2, conn_id: cid, h2_stream_id: sid,
        h2_peer_stream_win: init_win, h2_hpack_slot: init_hpack,
        timeout_ms:         tmo, h2_rx_buf: copy(h2_left), ..
    };
    slot_committed = true;
    return tunnel, resp2, http::Error { .. };
}

fn execute_masque_connect(
    session:    client::Session&,
    tunnel:     net::MasqueTunnelSession&,
    proxy_url:  const u8[:],
    reject_msg: const u8[:],
) -> net::MasqueTunnelSession, http::Response, http::Error {
    tunnel.state = net::MasqueTunnelState.Connecting;

    var req_path:    u8[..512]       = [];
    var req_headers: http::HeaderMap = http::HeaderMap { .. };
    guard net::build_masque_connect_request(tunnel, req_headers, req_path) else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "masque", "invalid MASQUE connect request",
        );
    }

    var full_url: u8[..2048] = [];
    guard proxy_url.len > 0 && proxy_url.len <= 256 &&
          proxy_url.len + req_path.len <= full_url.cap else {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "masque", "proxy_url exceeds capacity",
        );
    }
    full_url.append(proxy_url.trim_end_byte('/'));
    full_url.append(req_path[..]);

    var req = http::new_request("CONNECT", full_url[..]);
    for &e in req_headers.entries {
        http::set_header(req, http::entry_name(req_headers, e), http::entry_value(req_headers, e));
    }

    if session.mock_routes.len == 0 {
        return execute_masque_connect_live(session, tunnel, full_url[..], req, reject_msg);
    }

    let resp, err = client::do(session, req);
    if !http::ok(err) || !http::is_success(resp) {
        tunnel.state = net::MasqueTunnelState.Failed;
        let ret_err = if !http::ok(err) {
            err
        } else {
            http::make_error(resp.status_code, "masque", reject_msg)
        };
        return tunnel, resp, ret_err;
    }

    let caps_val = http::header(resp, "capsule-protocol");
    if !net::is_capsule_protocol_negotiated(caps_val) {
        tunnel.state = net::MasqueTunnelState.Failed;
        return tunnel, resp, http::make_error(
            rfc::STATUS_BAD_GATEWAY, "masque", "proxy missing required Capsule-Protocol: ?1 header",
        );
    }

    tunnel.state = net::MasqueTunnelState.Established;
    return tunnel, resp, http::Error { .. };
}

fn masque_live_send_capsule(
    session: client::Session&,
    tunnel:  const net::MasqueTunnelSession&,
    data:    const u8[:],
) -> bool {
    let idx = core::nest_lookup(g_live_masque_slots[..], unpack_live_rt_handle(tunnel.stream_id));
    guard idx >= 0 && idx < g_live_masque_slots.len else { return false; }
    let slot .= g_live_masque_slots[idx].value;
    if slot.mode == LIVE_MODE_H2 {
        guard !slot.h2_tx_broken else { return false; }
        let c_idx = session.pool.find_connection_index(slot.conn_id);
        guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
        return send_h2_realtime_data_frames(
            session.pool.conns[c_idx], slot.h2_stream_id, slot.timeout_ms, slot.h2_rx_buf,
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu, slot.h2_peer_stream_win,
            slot.h2_peer_eof, slot.h2_tx_broken, slot.rx_buf, data,
        );
    }
    let h3i = slot.h3_slot_idx;
    guard h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) else {
        return false;
    }
    let h3_slot .= g_h3_ep_pool[h3i].value;
    var wire_out: u8[>..] = [];
    let dl = wing::calc_body_deadline_ns(slot.timeout_ms);
    return http3::send_request_data(h3_slot.h3_conn, slot.h3_stream_id, data, false, wire_out) &&
        h3_ep_stream_write_all(h3_slot, slot.h3_stream_id, wire_out[..], false, dl);
}

fn masque_live_recv_capsule(
    session: client::Session&,
    tunnel:  const net::MasqueTunnelSession&,
    out_buf: u8[>..]&,
) -> bool {
    out_buf.clear();
    let idx = core::nest_lookup(g_live_masque_slots[..], unpack_live_rt_handle(tunnel.stream_id));
    guard idx >= 0 && idx < g_live_masque_slots.len else { return false; }
    let slot .= g_live_masque_slots[idx].value;
    if slot.mode == LIVE_MODE_H2 {
        if slot.rx_buf.len > 0 {
            out_buf.append(slot.rx_buf[..]);
            slot.rx_buf.clear();
            return true;
        }
        return recv_h2_realtime_chunk(
            session, slot.conn_id, slot.h2_stream_id, slot.timeout_ms, slot.h2_rx_buf,
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu, slot.h2_peer_stream_win,
            slot.h2_peer_eof, out_buf,
        );
    }
    let h3i = slot.h3_slot_idx;
    guard h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) else {
        return false;
    }
    let h3_slot .= g_h3_ep_pool[h3i].value;
    let dl = wing::calc_body_deadline_ns(slot.timeout_ms);
    guard h3_ep_step_io(h3_slot, dl, slot.h3_stream_id, true) else { return false; }
    return http3::drain_response_body(h3_slot.h3_conn, slot.h3_stream_id, out_buf) > 0;
}

fn masque_live_close(session: client::Session&, tunnel: net::MasqueTunnelSession&) {
    let h = unpack_live_rt_handle(tunnel.stream_id);
    let idx = core::nest_lookup(g_live_masque_slots[..], h);
    guard idx >= 0 && idx < g_live_masque_slots.len else { return; }
    let slot .= g_live_masque_slots[idx].value;
    if slot.mode == LIVE_MODE_H2 && slot.conn_id >= 0 {
        release_h2_realtime_stream(
            session, slot.conn_id, slot.h2_stream_id, true, slot.h2_rx_buf[..],
            slot.h2_pending_conn_wu, slot.h2_pending_strm_wu,
        );
        slot.h2_pending_conn_wu = 0;
        slot.h2_pending_strm_wu = 0;
    } else if slot.mode == LIVE_MODE_H3 {
        let h3i = slot.h3_slot_idx;
        if h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) {
            if g_h3_ep_pool[h3i].value.in_use > 0 {
                g_h3_ep_pool[h3i].value.in_use -= 1;
            }
            retire_h3_ep_stream(h3i, slot.h3_slot_gen, slot.h3_stream_id);
        }
    }
    release_live_rt_slot(g_live_masque_slots, g_live_masque_fs, h);
    tunnel.state = net::MasqueTunnelState.Closed;
    tunnel.stream_id = 0;
}

fn wt_live_connect(
    session: client::Session&,
    url:     const u8[:],
    origin:  const u8[:],
) -> realtime::WebTransportSession, http::Response, http::Error {
    var wt = realtime::WebTransportSession { .. };
    var resp = http::Response { .. };
    let parsed, url_err = url::parse(url);
    guard url_err == url::ParseError.None && parsed.valid else {
        return wt, resp, http::make_error(rfc::STATUS_BAD_REQUEST, "webtransport", "invalid WebTransport URL");
    }
    let w_h, ok_w = alloc_live_rt_slot(g_live_wt_slots, g_live_wt_fs);
    guard ok_w else {
        let err = http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "webtransport", "WebTransport handle table full",
        );
        return wt, resp, err;
    }
    var slot_committed = false;
    defer if !slot_committed {
        release_live_rt_slot(g_live_wt_slots, g_live_wt_fs, w_h);
    };
    var req = http::new_request("CONNECT", url);
    realtime::format_webtransport_connect_request(req, url, origin);
    var h3_slot: i64 = -1;
    var h3_gen = 0 as u64;
    var h3_sid = 0 as u64;
    let c_err = open_h3_extended_connect_stream(
        session, parsed, req.headers, rfc::WEBTRANSPORT_PROTOCOL, h3_slot, h3_gen, h3_sid, resp,
    );
    guard http::ok(c_err) else { return wt, resp, c_err; }
    var committed = false;
    defer if !committed && h3_slot >= 0 { retire_h3_ep_stream(h3_slot, h3_gen, h3_sid); };

    wt.session_id = h3_sid;
    guard realtime::handle_webtransport_response(wt, resp) else {
        return wt, resp, http::make_error(resp.status_code, "webtransport", "WebTransport session rejected");
    }
    guard h3_slot >= 0 && h3_slot < g_h3_ep_pool.len && is_live_h3_ep_slot(h3_slot, h3_gen) else {
        return wt, resp, http::make_error(rfc::STATUS_BAD_GATEWAY, "webtransport", "invalid HTTP/3 slot");
    }
    let slot .= g_h3_ep_pool[h3_slot].value;
    let raw_tp = quic::quic_endpoint_peer_tp(slot.qep, slot.conn_id);
    let peer_tp, ok_tp = quic::decode_transport_params(raw_tp[..], true);
    let quic_dgram_ok = slot.local_max_dgram_frame_size > 0 && ok_tp && peer_tp.max_datagram_frame_size > 0;
    let max_sess = realtime::effective_webtransport_max_sessions(
        slot.h3_conn.local_settings, slot.h3_conn.peer_settings, quic_dgram_ok,
    );
    let hid = pack_live_rt_handle(w_h);
    wt.handle_id = hid;
    let w_idx = core::nest_lookup(g_live_wt_slots[..], w_h);
    guard hid > 0 && w_idx >= 0 && w_idx < g_live_wt_slots.len else {
        return wt, resp, http::make_error(
            rfc::STATUS_SERVICE_UNAVAILABLE, "webtransport", "WebTransport handle table full",
        );
    }
    let tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    slot.in_use = goose_core::add_sat_i64(slot.in_use, 1) as i32;
    g_live_wt_slots[w_idx].value = LiveWtSlot {
        h3_slot_idx:  h3_slot, h3_slot_gen: h3_gen,
        h3_stream_id: h3_sid, max_sessions: max_sess, timeout_ms: tmo, ..
    };
    slot_committed = true;
    committed = true;
    return wt, resp, http::Error { .. };
}

fn wt_live_pump_capsules(wt: realtime::WebTransportSession&) -> bool {
    let idx = core::nest_lookup(g_live_wt_slots[..], unpack_live_rt_handle(wt.handle_id));
    guard idx >= 0 && idx < g_live_wt_slots.len else { return false; }
    let slot .= g_live_wt_slots[idx].value;
    let h3i = slot.h3_slot_idx;
    guard h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) else {
        return false;
    }
    let h3_slot .= g_h3_ep_pool[h3i].value;
    let dl = wing::calc_body_deadline_ns(slot.timeout_ms);
    guard h3_ep_step_io(h3_slot, dl, slot.h3_stream_id, true) else { return false; }
    var out_b: u8[>..] = [];
    let added = http3::drain_response_body(h3_slot.h3_conn, slot.h3_stream_id, out_b);
    guard added >= 0 else { return false; }
    if added > 0 {
        guard slot.rx_buf.try_append(out_b[..]) else { return false; }
    }
    if slot.rx_buf.len == 0 { return true; }

    var cap_buf: u8[>..] = [];
    cap_buf.append(slot.rx_buf[..]);
    var cap_copy: u8[>..] = [];
    cap_copy.append(slot.rx_buf[..]);
    let ok1 = realtime::process_webtransport_connect_capsules(wt, cap_buf);
    let ok2 = realtime::process_webtransport_demuxer_capsules(slot.demuxer, wt.session_id, cap_copy);
    guard slot.rx_buf.try_set(cap_buf[..]) else { return false; }
    return ok1 && ok2;
}

fn wt_live_close(wt: realtime::WebTransportSession&) {
    let h = unpack_live_rt_handle(wt.handle_id);
    let idx = core::nest_lookup(g_live_wt_slots[..], h);
    guard idx >= 0 && idx < g_live_wt_slots.len else { return; }
    let slot .= g_live_wt_slots[idx].value;
    let h3i = slot.h3_slot_idx;
    if h3i >= 0 && h3i < g_h3_ep_pool.len && is_live_h3_ep_slot(h3i, slot.h3_slot_gen) {
        if g_h3_ep_pool[h3i].value.in_use > 0 {
            g_h3_ep_pool[h3i].value.in_use -= 1;
        }
        retire_h3_ep_stream(h3i, slot.h3_slot_gen, slot.h3_stream_id);
    }
    release_live_rt_slot(g_live_wt_slots, g_live_wt_fs, h);
    wt.is_active = false;
    wt.handle_id = 0;
}
