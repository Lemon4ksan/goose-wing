// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/3 request encoding and live UDP datagram hop execution.
// ============================================================================
// HTTP/3 Datagram Helpers (client/session/h3_internal.goose, RFC 9114)
// ----------------------------------------------------------------------------
//   resolve_h3_target_ip (SSRF-checked) -> encode_h3_request
//     -> execute_cleartext_h3_datagram_hop (http:// dev/test endpoints only)
//     -> populate_h3_response_from_stream
//
// Usage:
//   let ok = client_internal::populate_h3_response_from_stream(st, resp);
// ============================================================================
namespace wing_client_internal;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h3_quic;
import fingerprint.profile;
import http.response;
import http.headers;
import http.altsvc;
import net.internal;
import net.tcp;
import net.udp;
import http3.connection;
import client.client;
import .dns_dial_internal;
import .hop_context_internal;
import .stage_bricks_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace rfc = wing_rfc;

fn encode_h3_request<B>(
    h3_conn:     http3::Connection&,
    sid:         u64,
    ctx:         const RequestExecutionContext&,
    current_url: const url::Url&,
    out:         B&,
) -> bool {
    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(current_url, path_buf) else { return false; }

    let saved_conn = copy(h3_conn);
    var committed = false;
    defer if !committed { out.clear(); h3_conn = copy(saved_conn); };
    out.clear();

    var auth_buf: u8[..300] = [];
    url::format_outgoing_host(current_url, auth_buf);
    var hop_hdrs = http::HeaderMap { .. };
    var unframed_body: u8[>..] = [];
    var req_trailers = http::HeaderMap { .. };
    if ctx.body_prechunked {
        guard prepare_unframed_h2_h3_request(
            ctx.headers, ctx.body[..], true, hop_hdrs, unframed_body, req_trailers,
        ) else {
            return false;
        }
    }
    let eff_body = if ctx.body_prechunked { unframed_body[..] } else { ctx.body[..] };
    let has_trailers = ctx.body_prechunked && req_trailers.entries.len > 0;
    let has_body = eff_body.len > 0;
    let ok_hdrs = if ctx.body_prechunked {
        http3::send_request_headers(
            h3_conn, sid, ctx.current_method[..], current_url.scheme(), auth_buf[..],
            path_buf[..], hop_hdrs, !has_body && !has_trailers, out,
        )
    } else {
        http3::send_request_headers(
            h3_conn, sid, ctx.current_method[..], current_url.scheme(), auth_buf[..],
            path_buf[..], ctx.headers, !has_body && !has_trailers, out,
        )
    };
    guard ok_hdrs else { return false; }

    if has_body {
        guard http3::send_request_data(h3_conn, sid, eff_body, !has_trailers, out) else {
            return false;
        }
    }
    if has_trailers {
        guard http3::send_request_trailers(h3_conn, sid, req_trailers, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

fn populate_h3_response_from_stream(
    h3_conn:     const http3::Connection&,
    sid:         u64,
    status_code: i32,
    current_url: const url::Url&,
    sent_hdrs:   const http::HeaderMap&,
    resp:        http::Response&,
) {
    http::reset_response(resp);
    resp.status_code = status_code;
    let _ = resp.protocol.try_set("HTTP/3");
    let _ = http3::copy_stream_headers(h3_conn, sid, resp.headers);
    for &e in resp.headers.entries {
        http::update_response_presence(resp, http::entry_name(resp.headers, e));
    }
    let _ = http3::copy_stream_trailers(h3_conn, sid, resp.trailers);
    let body_slice, ok_b = http3::get_response_body(h3_conn, sid);
    if ok_b { resp.body.append(body_slice); }
    resp.effective_url = copy(current_url.href);
    http::copy_headers(sent_hdrs, resp.sent_headers);
}

// Defense(altsvc-h3-ssrf): Validates Alt-Svc target host, port, and resolved IPs against
// session.ssrf_guard before opening UDP/QUIC; removing lets Alt-Svc headers reach loopback or
// metadata IPs.
fn resolve_h3_target_ip(
    session:     client::Session&,
    current_url: const url::Url&,
    h3_ep:       const http::AltSvcEndpoint&,
    now_sec:     i64,
    out_ip:      u8[..128]&,
) -> u16, bool {
    out_ip.clear();
    let target_host = if h3_ep.host.len > 0 { h3_ep.host[..] } else { current_url.hostname() };
    let target_port = if h3_ep.port > 0 { h3_ep.port } else { current_url.effective_port() as u16 };
    guard !is_ssrf_blocked_ip(session.ssrf_guard, target_host) else { return 0, false; }
    guard !is_ssrf_blocked_port(session.ssrf_guard, target_port) else { return 0, false; }

    var dns_candidates: net::DnsCandidate[..32] = [];
    var unused_ech:     u8[..512]               = [];
    let dns_err = resolve_and_validate_live_host(
        session, target_host, target_port, now_sec, dns_candidates, unused_ech, false,
    );
    guard http::ok(dns_err) else { return 0, false; }
    var chosen_ip_buf: u8[..64] = [];
    for &c in dns_candidates {
        guard chosen_ip_buf.try_set(c.ip[..]) else { return 0, false; }
        break;
    }
    guard chosen_ip_buf.len > 0 else { return 0, false; }
    let chosen_ip = chosen_ip_buf[..];
    let _, ok_ip = url::parse_ip_addr(chosen_ip);
    guard ok_ip && out_ip.try_set(chosen_ip) else { return 0, false; }
    return target_port, true;
}

// Executes an unencrypted HTTP/3 over UDP datagram hop (http:// dev/test endpoints only).
fn execute_cleartext_h3_datagram_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    chosen_ip:   const u8[:],
    target_port: u16,
    resp:        http::Response&,
) -> bool {
    // Unencrypted raw UDP datagram framing must never be used to fulfill https:// origins.
    guard !current_url.is_secure_scheme() else { return false; }

    let h3_settings = rfc::H3Settings { .. };
    var h3_conn = http3::new_client_connection(h3_settings);
    let sid, ok_s = http3::open_request_stream(h3_conn);
    guard ok_s else { return false; }
    var req_wire: u8[..4096] = [];
    guard encode_h3_request(h3_conn, sid, ctx, current_url, req_wire) else { return false; }

    var rx_buf: u8[1472] = [0; 1472];
    let eff_timeout = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let recvd = net::udp_exchange_dual(chosen_ip, target_port, req_wire[..], rx_buf[..], min(eff_timeout, 250));
    guard recvd > 0 && recvd <= rx_buf.len else { return false; }

    let h_err = http3::handle_stream_data(h3_conn, sid, true, rx_buf[..recvd], true);
    guard h_err == rfc::H3_ERR_NO_ERROR else { return false; }
    let sc, ok_sc = http3::get_status_code(h3_conn, sid);
    guard ok_sc else { return false; }

    populate_h3_response_from_stream(h3_conn, sid, sc, current_url, ctx.headers, resp);
    return true;
}
