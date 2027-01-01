// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live incremental HTTP/1.1 and HTTP/2 response body streaming with in-flight AbortSignal cancellation.
// ============================================================================
// Incremental Response Stream API (client/response_stream.goose)
// ----------------------------------------------------------------------------
//   open_response_stream (pipeline + H1/H2/H3 head)
//     -> read_response_stream_chunk (checks AbortSignal each read)
//     -> close_response_stream (cancels H2/H3 or releases socket)
//
// Usage:
//   var st = client::ResponseStream { .. };
//   let err = client::open_response_stream(session, req, sig, st);
// ============================================================================
namespace wing_client;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
    return client_internal::open_stream_with_pipeline(session, req, signal, out_stream);
}

// Closes `stream` idempotently. Returns clean, completed keep-alive/H2 connections back to
// `session.pool`; sends H2 `RST_STREAM(CANCEL)` and closes the socket if aborted or closed early.
fn close_response_stream(session: Session&, stream: ResponseStream&) {
    guard stream.active else { return; }
    let conn_id = stream.conn_id;
    stream.active = false;
    stream.conn_id = -1;
    if stream.proto == ResponseStreamProto.Http3 {
        client_internal::close_h3_response_stream(stream);
        return;
    }
    guard conn_id >= 0 else { return; }
    if stream.proto == ResponseStreamProto.Http2 && stream.h2_stream_id > 0 {
        // Defense(h2-spill-reclaim): Reclaim only this session's global H2 spill bytes on
        // every close path, including early aborts and connections already evicted from pool.
        let owner_tag = if stream.session_tag > 0 { stream.session_tag } else { session.h3_session_tag };
        client_internal::stream_clear_h2_spill(owner_tag, conn_id, stream.h2_stream_id);
    }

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
        let now_ns = goose_core::mul_sat_i64(effective_clock_us(session), 1000);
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

    if stream.framing == ResponseBodyFraming.Http3Stream {
        let n3, st3 = client_internal::read_h3_body_chunk(stream, dst, signal);
        if st3 == ResponseStreamReadStatus.Aborted {
            stream.aborted = true;
            close_response_stream(session, stream);
        } else if st3 == ResponseStreamReadStatus.Error || st3 == ResponseStreamReadStatus.Eof {
            if st3 == ResponseStreamReadStatus.Eof { stream.completed = true; }
            close_response_stream(session, stream);
        }
        return n3, st3;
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
