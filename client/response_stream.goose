// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live incremental HTTP/1.1 and HTTP/2 response body streaming with in-flight AbortSignal cancellation.
namespace wing_client;

import std;
import core;
import rfc.http;
import http.request;
import http.response;
import http.headers;
import net.pool;
import net.proxy;
import net.transport;
import wire.h1_exchange;
import .client;
import .stream;
import .session.hop_context_internal;
import .session.response_stream_internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// Opens a live HTTP/1.1 or HTTP/2 response stream, returning as soon as response headers arrive
// without buffering the body. Checks `signal.aborted` across DNS, dial, TLS, and header wait.
fn open_response_stream(
    session:    Session&,
    req:        const http::Request&,
    signal:     const AbortSignal&,
    out_stream: ResponseStream&,
) -> http::Error {
    out_stream = ResponseStream { .. };
    guard !signal.aborted else { return client_internal::make_abort_error(signal); }

    let now_us = effective_clock_us(session);
    let now_ns = core::mul_sat_i64(now_us, 1000);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);

    var url_val = core::Url { .. };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let prep_err = client_internal::prepare_stream_url_and_proxy(
        session, req, now_sec, url_val, proxy_url, proxy_chain,
    );
    guard http::ok(prep_err) else { return prep_err; }

    let conn_id, dial_err = client_internal::acquire_stream_pooled_conn(
        session, req, url_val, proxy_url[..], proxy_chain, now_sec, now_ms, now_ns, signal,
    );
    guard http::ok(dial_err) else { return dial_err; }
    var committed = false;
    defer if !committed {
        session.pool.close_pooled_connection(conn_id);
        out_stream = ResponseStream { .. };
    };
    guard !signal.aborted else { return client_internal::make_abort_error(signal); }

    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "connection lost after dial");
    }
    let read_tmo = client_internal::calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    out_stream.read_timeout_ms = read_tmo;
    out_stream.max_body_bytes = if session.unlimited_response_stream {
        0
    } else if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    let _ = out_stream.effective_url.try_set(url_val.href[..]);

    let conn .= session.pool.conns[c_idx];
    let head_err = if conn.protocol == net::NegotiatedProtocol.Http2 {
        client_internal::open_h2_response_stream(
            conn, req, url_val, url_val.is_secure_scheme(), read_tmo, signal, out_stream,
        )
    } else {
        client_internal::open_h1_response_stream(conn, req, url_val, read_tmo, signal, out_stream)
    };
    guard http::ok(head_err) else { return head_err; }

    out_stream.conn_id = conn_id;
    out_stream.active = true;
    committed = true;
    return http::Error { .. };
}

// Closes `stream` idempotently. Returns clean, completed keep-alive/H2 connections back to
// `session.pool`; sends H2 `RST_STREAM(CANCEL)` and closes the socket if aborted or closed early.
fn close_response_stream(session: Session&, stream: ResponseStream&) {
    guard stream.active else { return; }
    let conn_id = stream.conn_id;
    stream.active = false;
    stream.conn_id = -1;
    guard conn_id >= 0 else { return; }

    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return; }
    let conn .= session.pool.conns[c_idx];

    if stream.proto == ResponseStreamProto.Http2 && (!stream.completed || stream.aborted) {
        client_internal::send_h2_rst_cancel(conn, stream.h2_stream_id);
        session.pool.close_pooled_connection(conn_id);
        return;
    }
    let clean_h1 = stream.proto == ResponseStreamProto.Http1 &&
        stream.completed &&
        stream.keep_alive &&
        !stream.aborted &&
        stream.rx_buf.len == 0 &&
        !conn.source_exhausted;
    let clean_h2 = stream.proto == ResponseStreamProto.Http2 &&
        stream.completed &&
        !stream.aborted &&
        !stream.h2_saw_goaway &&
        !stream.h2_retire_conn &&
        !conn.no_new_exchanges &&
        conn.rx_buf.try_set(stream.rx_buf[..]);
    if clean_h1 || clean_h2 {
        let now_ns = core::mul_sat_i64(effective_clock_us(session), 1000);
        session.pool.release_connection(conn_id, now_ns);
        return;
    }
    session.pool.close_pooled_connection(conn_id);
}

// Pulls the next incremental body chunk directly from the live socket into `dst` (up to `dst.len`).
// Immediately cancels via TCP close (HTTP/1.1) or `RST_STREAM(CANCEL)` (HTTP/2) if `signal.aborted`.
fn read_response_stream_chunk(
    session: Session&,
    stream:  ResponseStream&,
    dst:     u8[:],
    signal:  const AbortSignal&,
) -> i64, ResponseStreamReadStatus {
    guard stream.active && dst.len > 0 else { return 0, ResponseStreamReadStatus.Error; }
    if signal.aborted {
        stream.aborted = true;
        close_response_stream(session, stream);
        return 0, ResponseStreamReadStatus.Aborted;
    }
    let buffered = client_internal::stream_drain_decoded_buf(stream, dst);
    if buffered > 0 { return buffered, ResponseStreamReadStatus.Data; }
    if stream.completed {
        close_response_stream(session, stream);
        return 0, ResponseStreamReadStatus.Eof;
    }

    let c_idx = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        close_response_stream(session, stream);
        return 0, ResponseStreamReadStatus.Error;
    }
    let conn .= session.pool.conns[c_idx];
    var n: i64 = 0;
    var st = ResponseStreamReadStatus.Eof;
    if stream.framing == ResponseBodyFraming.ContentLength {
        n, st = client_internal::read_h1_fixed_chunk(conn, stream, dst, signal);
    } else if stream.framing == ResponseBodyFraming.Chunked {
        n, st = client_internal::read_h1_chunked_chunk(conn, stream, dst, signal);
    } else if stream.framing == ResponseBodyFraming.CloseDelimited {
        n, st = client_internal::read_h1_eof_chunk(conn, stream, dst, signal);
    } else if stream.framing == ResponseBodyFraming.Http2Stream {
        n, st = client_internal::read_h2_body_chunk(conn, stream, dst, signal);
    }
    if st == ResponseStreamReadStatus.Aborted {
        stream.aborted = true;
        close_response_stream(session, stream);
    } else if st == ResponseStreamReadStatus.Error {
        close_response_stream(session, stream);
    } else if st == ResponseStreamReadStatus.Eof {
        stream.completed = true;
        close_response_stream(session, stream);
    }
    return n, st;
}
