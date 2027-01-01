// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal live HTTP/1.1 and HTTP/2 incremental response streaming and AbortSignal helpers.
// ============================================================================
// Response Stream Internals (client/session/response_stream_internal.goose)
// ----------------------------------------------------------------------------
//   open_stream_with_pipeline -> prepare_stream_url_and_proxy
//     -> open_{h1,h2,h3}_response_stream (AbortSignal-aware header wait)
//     -> read_h1_{fixed,chunked,eof}_chunk / read_{h2,h3}_body_chunk
//     -> stream_drain_decoded_buf / send_h2_rst_cancel / close_h3_response_stream
//
// Usage:
//   let n = client_internal::stream_drain_decoded_buf(stream, dst);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.h3_quic;
import http.request;
import http.response;
import http.headers;
import http.headers.chunked;
import http.altsvc;
import http.hsts;
import cookie.engine;
import net.pool;
import net.proxy;
import net.transport;
import http2.framing;
import http2.hpack;
import quic.endpoint;
import http3.connection;
import tls.types;
import tls.backend;
import wire.types;
import wire.pipeline;
import wire.h1_exchange;
import wire.hpack;
import wire.h2;
import client.redirect;
import client.client;
import client.stream;
import .ssrf;
import .dns_dial_internal;
import .hop_context_internal;
import .stage_bricks_internal;
import .h1_h2_internal;
import .h3_quic_internal;
import .hop_dispatch_internal;
import .pipeline_internal;

namespace client = wing_client;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

const STREAM_ABORT_POLL_SLICE_MS: u32 = 50;

const H2_STREAM_WU_THRESHOLD_FALLBACK: u32 = 32768;
// RFC 9113 Section 6.10: CONTINUATION - Bounds CONTINUATION flood frames (CVE-2024-28182).
const H2_STREAM_MAX_CONT_FRAMES: u32 = 16;

struct H2StreamDataSpill {
    session_tag: u64 = 0,
    conn_id:     i32 = -1,
    stream_id:   u32 = 0,
    pos:         i64 = 0,
    off:         i64 = 0,
    len:         i64 = 0,
}

var g_h2_stream_spill_entries: H2StreamDataSpill[>..] = [];
var g_h2_stream_spill_bytes:   u8[>..]                = [];

fn stream_push_h2_spill(session_tag: u64, conn_id: i32, stream_id: u32, data: const u8[:]) {
    guard data.len > 0 else { return; }
    let off = g_h2_stream_spill_bytes.len;
    g_h2_stream_spill_bytes.append(data);
    g_h2_stream_spill_entries.push(H2StreamDataSpill {
        session_tag: session_tag,
        conn_id:     conn_id,
        stream_id:   stream_id,
        pos:         0,
        off:         off,
        len:         data.len,
    });
}

fn stream_clear_h2_spill(session_tag: u64, conn_id: i32, stream_id: u32) {
    // Defense(h2-spill-owner): Match session_tag so one session closing (conn_id=1, stream_id=1)
    // cannot drop another session's undrained H2 spill bytes.
    var any_left = false;
    for &e in g_h2_stream_spill_entries {
        if e.session_tag == session_tag && e.conn_id == conn_id &&
            (stream_id == 0 || e.stream_id == stream_id) {
            e.session_tag = 0;
            e.conn_id = -1;
            e.len = 0;
            e.pos = 0;
        } else if e.conn_id >= 0 && e.pos < e.len {
            any_left = true;
        }
    }
    if !any_left {
        g_h2_stream_spill_entries.clear();
        g_h2_stream_spill_bytes.clear();
    }
}

fn stream_drain_h2_spill(stream: const client::ResponseStream&, dst: u8[:]) -> i64 {
    guard dst.len > 0 && g_h2_stream_spill_entries.len > 0 else { return 0; }
    var copied: i64 = 0;
    var any_left = false;
    for &e in g_h2_stream_spill_entries {
        guard e.conn_id >= 0 && e.pos < e.len else { continue; }
        if e.session_tag == stream.session_tag && e.conn_id == stream.conn_id &&
            e.stream_id == stream.h2_stream_id && copied < dst.len {
            let rem = e.len - e.pos;
            let take = min(rem, dst.len - copied);
            let spill_n = g_h2_stream_spill_bytes.len;
            let s_ok = take > 0 && e.off >= 0 && e.pos >= 0 &&
                e.off <= spill_n && e.pos <= spill_n - e.off && take <= spill_n - (e.off + e.pos);
            if s_ok {
                let s_start = e.off + e.pos;
                let s_end = s_start + take;
                guard s_start >= 0 && s_end >= s_start && s_end <= g_h2_stream_spill_bytes.len else { continue; }
                core::copy_bytes_fast(dst, copied, g_h2_stream_spill_bytes[s_start..s_end]);
                e.pos += take;
                copied += take;
            }
            if e.pos >= e.len {
                e.session_tag = 0;
                e.conn_id = -1;
                e.len = 0;
                e.pos = 0;
            } else {
                any_left = true;
            }
        } else {
            any_left = true;
        }
    }
    if !any_left {
        g_h2_stream_spill_entries.clear();
        g_h2_stream_spill_bytes.clear();
    }
    return copied;
}

fn make_abort_error(signal: const client::AbortSignal&) -> http::Error {
    let msg = if signal.reason.len > 0 { signal.reason[..] } else { "request aborted" };
    return http::make_error(client::STATUS_ABORTED, "abort", msg);
}

// Polls `t.recv_slice` in bounded slices so `signal.aborted` cancels stalled sockets promptly.
// Returns `(bytes_or_code, was_aborted)`.
fn stream_recv_abortable(
    t:          net::Transport&,
    dst:        u8[:],
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
) -> i32, bool {
    guard !signal.aborted else { return 0, true; }
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    loop {
        guard !signal.aborted else { return 0, true; }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(deadline_ns, timeout_ms);
        guard ok_t else { return -2, false; }
        let step_ms = min(rem_ms, STREAM_ABORT_POLL_SLICE_MS);
        let n = t.recv_slice(dst, step_ms);
        if n == -2 {
            continue;
        }
        return n, false;
    }
}

fn send_h2_rst_cancel(conn: net::PooledConnection&, stream_id: u32) {
    guard stream_id > 0 else { return; }
    var frame: u8[..32] = [];
    if wire::encode_rst_stream_frame(stream_id, rfc::H2_ERR_CANCEL, frame) {
        if !wing::send_all(conn.transport, frame[..]) {
            conn.no_new_exchanges = true;
        }
    }
}

fn retire_h3_ep_stream(slot_idx: i64, slot_gen: u64, stream_id: u64) {
    guard stream_id > 0 && slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        is_live_h3_ep_slot(slot_idx, slot_gen) else { return; }
    let slot .= g_h3_ep_pool[slot_idx].value;
    let _ = http3::cancel_request_stream(slot.h3_conn, stream_id);
    var dec_bytes: u8[>..] = [];
    let _ = http3::drain_qpack_decoder_stream(slot.h3_conn, dec_bytes);
    if dec_bytes.len > 0 && slot.qdec_sid != 18446744073709551615 {
        let _ = quic::quic_endpoint_stream_write(slot.qep, slot.conn_id, slot.qdec_sid, dec_bytes[..], false);
    }
    let _ = quic::quic_endpoint_stream_reset(slot.qep, slot.conn_id, stream_id, rfc::H3_ERR_REQUEST_CANCELLED);
    let _ = quic::quic_endpoint_stream_stop_sending(
        slot.qep, slot.conn_id, stream_id, rfc::H3_ERR_REQUEST_CANCELLED,
    );
    h3_ep_flush_tx(slot, max(core::sim_now_ns(), 0) as u64);
}

fn stream_drain_decoded_buf(stream: client::ResponseStream&, dst: u8[:]) -> i64 {
    guard dst.len > 0 else { return 0; }
    var copied: i64 = 0;
    let pos = stream.decoded_pos;
    if pos >= 0 && pos < stream.decoded_buf.len {
        let avail = stream.decoded_buf.len - pos;
        let take = min(avail, dst.len);
        let end_pos = pos + take;
        guard end_pos >= pos && end_pos <= stream.decoded_buf.len else { return 0; }
        core::copy_bytes_fast(dst, 0, stream.decoded_buf[pos..end_pos]);
        stream.decoded_pos = end_pos;
        copied = take;
        if stream.decoded_pos >= stream.decoded_buf.len {
            stream.decoded_buf.clear();
            stream.decoded_pos = 0;
        }
    }
    if copied >= 0 && copied < dst.len && g_h2_stream_spill_entries.len > 0 {
        let extra = stream_drain_h2_spill(stream, dst[copied..]);
        copied = goose_core::add_sat_i64(copied, extra);
    }
    return copied;
}

fn stream_record_body_bytes(stream: client::ResponseStream&, added: i64) -> bool {
    guard added >= 0 else { return false; }
    let next_total = goose_core::add_sat_u64(stream.bytes_read, added as! u64);
    guard stream.max_body_bytes == 0 || next_total <= stream.max_body_bytes else {
        return false;
    }
    stream.bytes_read = next_total;
    return true;
}

// Validates one Transfer-Encoding header value (`identity`*, trailing `chunked` at most once).
fn validate_h1_te_header_value(val: const u8[:], saw_chunked: bool&) -> bool {
    let trimmed = val.trim_lws();
    guard trimmed.len > 0 && http::validate_transfer_encoding_value(trimmed) else { return false; }
    var tok = goose_core::make_byte_tokenizer(trimmed, ',');
    loop {
        let piece, ok_t = goose_core::token_next(tok);
        guard ok_t else { break; }
        let clean = piece.trim_lws();
        guard clean.len > 0 && !saw_chunked else { return false; }
        if clean.eq_ascii_fold("chunked") {
            saw_chunked = true;
        } else {
            guard clean.eq_ascii_fold("identity") else { return false; }
        }
    }
    return true;
}

// Validates every Transfer-Encoding header in `headers` for single final `chunked` coding.
// Returns `(has_te, valid)`.
fn validate_h1_response_te(headers: const http::HeaderMap&) -> bool, bool {
    var has_te = false;
    var saw_chunked = false;
    for &entry in headers.entries {
        guard http::entry_name(headers, entry).eq_ascii_fold("transfer-encoding") else { continue; }
        has_te = true;
        guard !saw_chunked else { return true, false; }
        guard validate_h1_te_header_value(http::entry_value(headers, entry), saw_chunked) else {
            return true, false;
        }
    }
    if !has_te {
        return false, true;
    }
    return true, saw_chunked;
}

fn validate_h1_framing_headers(
    resp:   const http::Response&,
    has_te: bool,
) -> bool {
    let is_http10 = resp.protocol[..] == "HTTP/1.0";
    guard !is_http10 || (!has_te && !resp.had_te_cl_conflict) else { return false; }
    let has_cl = http::has_header(resp.headers, "Content-Length");
    if resp.status_code == rfc::STATUS_NO_CONTENT || resp.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        return !has_te && !has_cl && !resp.had_te_cl_conflict;
    }
    if resp.status_code == rfc::STATUS_NOT_MODIFIED {
        return !has_te && !resp.had_te_cl_conflict;
    }
    return true;
}

fn headers_have_token(headers: const http::HeaderMap&, name: const u8[:], token: const u8[:]) -> bool {
    for &entry in headers.entries {
        guard http::entry_name(headers, entry).eq_ascii_fold(name) else { continue; }
        if http::header_has_token(http::entry_value(headers, entry), token) {
            return true;
        }
    }
    return false;
}

fn classify_h1_stream_framing(
    method:     const u8[:],
    resp:       const http::Response&,
    out_stream: client::ResponseStream&,
) -> bool {
    let has_close = headers_have_token(resp.headers, "Connection", "close");
    let is_http10 = resp.protocol[..] == "HTTP/1.0";
    out_stream.keep_alive = if is_http10 {
        !has_close && headers_have_token(resp.headers, "Connection", "keep-alive")
    } else {
        !has_close
    };
    if resp.had_te_cl_conflict || resp.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        out_stream.keep_alive = false;
    }
    let has_te, te_ok = validate_h1_response_te(resp.headers);
    guard validate_h1_framing_headers(resp, has_te) else { return false; }
    guard !has_te || te_ok else { return false; }

    if method.eq_ascii_fold(rfc::METHOD_HEAD) || rfc::is_empty_body_status(resp.status_code) {
        out_stream.framing = client::ResponseBodyFraming.Empty;
        out_stream.content_length = 0;
        out_stream.completed = true;
        return true;
    }
    if has_te {
        out_stream.framing = client::ResponseBodyFraming.Chunked;
        out_stream.content_length = -1;
        out_stream.chunk_decoder = client::ChunkedStreamDecoder { .. };
        return true;
    }
    let cl_hdr = http::find_header(resp.headers, "Content-Length");
    if cl_hdr.len > 0 {
        let cl_val, ok_cl = client::parse_content_length_value(cl_hdr);
        guard ok_cl && cl_val >= 0 else { return false; }
        guard out_stream.max_body_bytes == 0 || (cl_val as u64) <= out_stream.max_body_bytes else {
            return false;
        }
        out_stream.framing = client::ResponseBodyFraming.ContentLength;
        out_stream.content_length = cl_val;
        out_stream.completed = cl_val == 0;
        return true;
    }
    out_stream.framing = client::ResponseBodyFraming.CloseDelimited;
    out_stream.content_length = -1;
    out_stream.keep_alive = false;
    return true;
}

// Parses an HTTP/1.1 response head block into `out_stream`, returning `(is_interim_1xx, ok)`.
//
// Example:
//   head_bytes = "HTTP/1.1 200 OK\r\nContent-Length: 5", method = "GET"
//   returns: is_interim = false, ok = true (out_stream.status_code = 200, content_length = 5)
fn parse_h1_head_block_into_stream(
    head_bytes: const u8[:],
    method:     const u8[:],
    out_stream: client::ResponseStream&,
) -> bool, bool {
    let crlf = goose_core::find_crlf(head_bytes);
    guard crlf > 0 && crlf <= head_bytes.len else { return false, false; }
    var tmp_resp = http::Response { .. };
    guard wing::parse_h1_status_line(head_bytes[..crlf], tmp_resp) else { return false, false; }
    let hdr_start = goose_core::add_sat_i64(crlf, 2);
    if hdr_start >= 0 && hdr_start < head_bytes.len {
        guard wing::parse_h1_header_block(head_bytes[hdr_start..], tmp_resp) else {
            return false, false;
        }
    }
    wing::strip_conflicting_content_length(tmp_resp);
    if tmp_resp.status_code >= 100 && tmp_resp.status_code < 200 &&
        tmp_resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS {
        guard !tmp_resp.had_te_cl_conflict &&
              !http::has_header(tmp_resp.headers, "Transfer-Encoding") &&
              !http::has_header(tmp_resp.headers, "Content-Length") else {
            return false, false;
        }
        return true, true;
    }
    guard classify_h1_stream_framing(method, tmp_resp, out_stream) else { return false, false; }
    out_stream.status_code = tmp_resp.status_code;
    let _ = out_stream.protocol.try_set(tmp_resp.protocol[..]);
    http::copy_headers(tmp_resp.headers, out_stream.headers);
    return false, true;
}

fn read_h1_response_head_abortable(
    conn:       net::PooledConnection&,
    method:     const u8[:],
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    if conn.rx_buf.len > 0 {
        guard out_stream.rx_buf.try_append(conn.rx_buf[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "rx buffer overflow");
        }
        conn.rx_buf.clear();
    }
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    var interim_count: i32      = 0;
    var scratch:       u8[4096] = [0; 4096];
    loop {
        let sep = goose_core::fast_find_crlfcrlf(out_stream.rx_buf[..]);
        if sep >= 0 && sep <= out_stream.rx_buf.len {
            let body_off = sep + 4;
            let is_interim, ok_head = parse_h1_head_block_into_stream(
                out_stream.rx_buf[..sep], method, out_stream,
            );
            guard ok_head else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "malformed HTTP/1.1 response head");
            }
            out_stream.rx_buf.compact_wire_buffer(body_off);
            if !is_interim { return http::Error { .. }; }
            // Defense(h1-1xx-cap): Cap consecutive interim 1xx responses at 5 (RFC 9110 Section 15.2).
            interim_count += 1;
            guard interim_count <= 5 else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "excessive 1xx interim responses");
            }
            continue;
        }
        guard !signal.aborted else { return make_abort_error(signal); }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(deadline_ns, timeout_ms);
        guard ok_t else {
            return http::make_error(rfc::STATUS_GATEWAY_TIMEOUT, "stream", "response header timeout");
        }
        let n, aborted = stream_recv_abortable(conn.transport, scratch[..], rem_ms, signal);
        guard !aborted else { return make_abort_error(signal); }
        guard n > 0 && n <= scratch.len && out_stream.rx_buf.try_append(scratch[..n]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "connection closed reading response head");
        }
    }
}

// Validates every Transfer-Encoding header on an outbound request (`chunked` final coding, max 1 entry).
// Returns `(has_te, valid)`.
fn validate_h1_request_te(headers: const http::HeaderMap&) -> bool, bool {
    var te_count: i64 = 0;
    var valid = false;
    for &entry in headers.entries {
        guard http::entry_name(headers, entry).eq_ascii_fold("transfer-encoding") else { continue; }
        te_count += 1;
        guard te_count == 1 else { return true, false; }
        valid = http::validate_transfer_encoding_value(http::entry_value(headers, entry));
    }
    if te_count == 0 {
        return false, true;
    }
    return true, valid;
}

fn prepare_h1_stream_wire(
    req:            const http::Request&,
    url_val:        const url::Url&,
    head_wire:      u8[..4096]&,
    chunk_wire:     u8[>..]&,
    use_chunk_wire: bool&,
) -> http::Error {
    let has_te, te_ok = validate_h1_request_te(req.headers);
    guard !has_te || (te_ok && (!req.body_prechunked || req.body.len > 0)) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "invalid HTTP/1.1 Transfer-Encoding request");
    }
    guard wing::serialize_h1_request(req, url_val, head_wire) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "failed to serialize HTTP/1.1 request");
    }
    use_chunk_wire = has_te && !req.body_prechunked;
    if use_chunk_wire {
        guard http::encode_chunked_payload(req.body[..], req.trailers, 4096, chunk_wire) else {
            return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "failed to encode HTTP/1.1 chunked body");
        }
    }
    return http::Error { .. };
}

fn send_h1_stream_request(
    conn:             net::PooledConnection&,
    req:              const http::Request&,
    url_val:          const url::Url&,
    timeout_ms:       u32,
    write_timeout_ms: i64,
    is_http1_0:       bool,
    signal:           const client::AbortSignal&,
    out_stream:       client::ResponseStream&,
) -> http::Error {
    var head_wire:  u8[..4096] = [];
    var chunk_wire: u8[>..]    = [];
    defer core::secure_zeroize_slice(chunk_wire[..]);
    var use_chunk_wire = false;
    let prep_err = prepare_h1_stream_wire(req, url_val, head_wire, chunk_wire, use_chunk_wire);
    guard http::ok(prep_err) else { return prep_err; }
    if is_http1_0 {
        let has_te, _ = validate_h1_request_te(req.headers);
        guard !has_te && !req.body_prechunked && !use_chunk_wire else {
            return http::make_error(
                rfc::STATUS_BAD_REQUEST, "stream", "Transfer-Encoding: chunked is prohibited on HTTP/1.0",
            );
        }
        let v_pos = goose_core::find(head_wire[..], " HTTP/1.1\r\n");
        let v_off = v_pos + 8;
        if v_pos >= 0 && v_off >= 0 && v_off < head_wire.len {
            head_wire[v_off] = '0';
        }
    }
    guard !signal.aborted else { return make_abort_error(signal); }
    let wr_dl = if write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(write_timeout_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, head_wire[..], wr_dl) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/1.1 request head");
    }
    let body_wire = if use_chunk_wire { chunk_wire[..] } else { req.body[..] };
    if body_wire.len > 0 {
        guard !signal.aborted else { return make_abort_error(signal); }
        guard send_all_deadline(conn.transport, body_wire, wr_dl) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/1.1 request body");
        }
    }
    out_stream.proto = client::ResponseStreamProto.Http1;
    return read_h1_response_head_abortable(conn, req.method[..], timeout_ms, signal, out_stream);
}

fn open_h1_response_stream(
    conn:       net::PooledConnection&,
    req:        const http::Request&,
    url_val:    const url::Url&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    return send_h1_stream_request(conn, req, url_val, timeout_ms, 0, false, signal, out_stream);
}

fn open_h1_response_stream(
    session:    client::Session&,
    conn:       net::PooledConnection&,
    ctx:        const RequestExecutionContext&,
    url_val:    const url::Url&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    var hop_req = http::Request { .. };
    defer if hop_req.body.len > 0 {
        core::secure_zeroize_slice(hop_req.body[..]);
    };
    let _ = hop_req.method.try_set(ctx.current_method[..]);
    hop_req.url = copy(url_val.href);
    http::copy_headers(ctx.headers, hop_req.headers);
    if ctx.body.len > 0 { hop_req.body.append(ctx.body[..]); }
    hop_req.body_prechunked = ctx.body_prechunked;
    return send_h1_stream_request(
        conn, hop_req, url_val, timeout_ms, session.write_timeout_ms, session.http1_0, signal, out_stream,
    );
}

fn flush_h2_realtime_window_updates(
    conn:         net::PooledConnection&,
    stream_id:    u32,
    pending_conn: u32&,
    pending_strm: u32&,
    stream_ended: bool,
) -> bool {
    let hidx = conn.hpack_slot as i64;
    let conn_thr = if hidx >= 0 && hidx < g_h2_mux_local_conn_win.len {
        calc_h2_wu_threshold(g_h2_mux_local_conn_win[hidx])
    } else {
        H2_STREAM_WU_THRESHOLD_FALLBACK
    };
    let strm_thr = if hidx >= 0 && hidx < g_h2_mux_local_init_win.len {
        calc_h2_wu_threshold(g_h2_mux_local_init_win[hidx])
    } else {
        H2_STREAM_WU_THRESHOLD_FALLBACK
    };
    var wu: u8[..32] = [];
    if stream_ended {
        pending_strm = 0;
    }
    if pending_conn > 0 && (stream_ended || pending_conn >= conn_thr) {
        guard wire::encode_window_update_frame(0, pending_conn, wu) else { return false; }
        pending_conn = 0;
    }
    if !stream_ended && pending_strm >= strm_thr {
        guard wire::encode_window_update_frame(stream_id, pending_strm, wu) else {
            return false;
        }
        pending_strm = 0;
    }
    guard wu.len > 0 else { return true; }
    return wing::send_all(conn.transport, wu[..]);
}

fn flush_h2_stream_window_updates(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
) -> bool {
    return flush_h2_realtime_window_updates(
        conn, stream.h2_stream_id, stream.h2_pending_conn_wu, stream.h2_pending_strm_wu, stream.completed,
    );
}

// Strips RFC 9113 Section 6.2 optional Pad Length and Priority fields from a HEADERS payload.
//
// Example:
//   flags = 0, payload = [0x88]
//   returns: [0x88], ok = true
fn strip_h2_headers_fragment(flags: u8, payload: const u8[:]) -> const u8[:], bool {
    var start: i64 = 0;
    var end = payload.len;
    if (flags & rfc::H2_FLAG_PADDED) != 0 {
        guard payload.len >= 1 else { return "", false; }
        let pad_len = payload[0] as i64;
        start = 1;
        guard goose_core::add_sat_i64(start, pad_len) <= end else { return "", false; }
        end = goose_core::sub_sat_i64(end, pad_len);
    }
    if (flags & rfc::H2_FLAG_PRIORITY) != 0 {
        guard goose_core::add_sat_i64(start, 5) <= end else { return "", false; }
        start = goose_core::add_sat_i64(start, 5);
    }
    guard start >= 0 && start <= end && end <= payload.len else { return "", false; }
    return payload[start..end], true;
}

// Strips RFC 9113 Section 6.1 optional Pad Length from a DATA payload.
//
// Example:
//   flags = 0, payload = "chunk"
//   returns: "chunk", ok = true
fn strip_h2_data_payload(flags: u8, payload: const u8[:]) -> const u8[:], bool {
    guard (flags & rfc::H2_FLAG_PADDED) != 0 else { return payload, true; }
    guard payload.len >= 1 else { return "", false; }
    let pad_len = payload[0] as i64;
    guard 1 + pad_len <= payload.len else { return "", false; }
    let end = payload.len - pad_len;
    guard end >= 1 && end <= payload.len else { return "", false; }
    return payload[1..end], true;
}

fn handle_h2_stream_control_frame(
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    stream:  client::ResponseStream&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        stream.h2_saw_goaway = true;
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return false; }
        if hdr.stream_id == 0 {
            let next_win = goose_core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_win <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            conn.h2_peer_conn_send_window = next_win;
        }
        return true;
    }
    var dummy_state = H2RecvState { .. };
    var ctrl_out: u8[..64] = [];
    guard process_h2_control_frame(hdr, payload, conn, enc_dt, dummy_state, ctrl_out) else { return false; }
    if dummy_state.retire_conn { stream.h2_retire_conn = true; }
    if ctrl_out.len > 0 {
        return wing::send_all(conn.transport, ctrl_out[..]);
    }
    return true;
}

// Decodes an initial HTTP/2 HPACK header block into `out_stream`, returning `(is_interim_1xx, ok)`.
//
// Example:
//   hdr_flags = H2_FLAG_END_HEADERS, frag = [0x88] (:status 200)
//   returns: is_interim = false, ok = true (out_stream.status_code = 200)
fn decode_h2_initial_headers_into_stream(
    hdr_flags:  u8,
    frag:       const u8[:],
    dec_dt:     http2::DynamicTable&,
    out_stream: client::ResponseStream&,
) -> bool, bool {
    var pseudo = http2::PseudoHeaders { .. };
    var hdrs = http::HeaderMap { .. };
    let derr = wire::decode_hpack_to_map(dec_dt, frag, pseudo, hdrs, 65535, true);
    guard derr == rfc::H2_ERR_NO_ERROR && pseudo.has_status &&
        pseudo.status != rfc::STATUS_SWITCHING_PROTOCOLS else {
        return false, false;
    }
    if pseudo.status >= 100 && pseudo.status < 200 {
        guard (hdr_flags & rfc::H2_FLAG_END_STREAM) == 0 else { return false, false; }
        return true, true;
    }
    out_stream.status_code = pseudo.status;
    http::copy_headers(hdrs, out_stream.headers);
    let cl_hdr = http::find_header(out_stream.headers, "Content-Length");
    if cl_hdr.len > 0 {
        let cl_val, ok_cl = client::parse_content_length_value(cl_hdr);
        guard ok_cl && cl_val >= 0 else { return false, false; }
        guard out_stream.max_body_bytes == 0 || (cl_val as u64) <= out_stream.max_body_bytes else {
            return false, false;
        }
        out_stream.content_length = cl_val;
    }
    if (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0 || out_stream.h2_is_head {
        let expect_body = !out_stream.h2_is_head && !rfc::is_empty_body_status(out_stream.status_code);
        guard !expect_body || out_stream.content_length <= 0 else {
            return false, false;
        }
        out_stream.completed = true;
    }
    return false, true;
}

fn try_pop_buffered_h2_frame<B>(
    rx_buf:         u8[..65536]&,
    out_hdr:        http2::FrameHeader&,
    out_pay:        B&,
    max_frame_size: u32 = H2_DEFAULT_CLIENT_MAX_FRAME_SIZE,
) -> bool, bool {
    guard rx_buf.len >= rfc::H2_FRAME_HEADER_LEN else { return false, true; }
    let eff_max = min(max_frame_size, out_pay.cap as u32);
    let hdr, h_err = http2::parse_frame_header(rx_buf[..], eff_max);
    guard h_err == rfc::H2_ERR_NO_ERROR else { return false, false; }
    let total = rfc::H2_FRAME_HEADER_LEN + hdr.length;
    guard total >= rfc::H2_FRAME_HEADER_LEN && rx_buf.len >= total else { return false, true; }
    guard out_pay.try_set(rx_buf[rfc::H2_FRAME_HEADER_LEN..total]) else { return false, false; }
    rx_buf.compact_wire_buffer(total);
    out_hdr = hdr;
    return true, true;
}

// H2FrameReadMode controls which buffer/queue sources `read_h2_frame_abortable` checks
// before reading more bytes from the socket. Default is `MuxWithQueued`.
enum H2FrameReadMode {
    // Checks `stream.rx_buf` first, then the per-stream mux queue, then the shared raw
    // mux RX buffer (falling back to `stream.rx_buf` if no valid HPACK/mux slot exists).
    MuxWithQueued,
    // Skips `stream.rx_buf` and the per-stream mux queue so `CONTINUATION` frames are
    // read directly from the shared raw mux RX buffer in wire order.
    MuxRawOnly,
    // Forces reading solely through `stream.rx_buf`, bypassing mux buffers even when
    // `conn.hpack_slot` is valid (currently no internal call site passes this mode).
    PrivateBufOnly,
}

fn read_h2_mux_raw_frame_abortable<B>(
    conn:         net::PooledConnection&,
    stream:       client::ResponseStream&,
    hpack_idx:    i32,
    timeout_ms:   u32,
    signal:       const client::AbortSignal&,
    out_hdr:      http2::FrameHeader&,
    out_pay:      B&,
    eff_deadline: i64,
) -> bool, bool {
    if stream.rx_buf.len > 0 {
        guard mux_raw_rx_append(hpack_idx, stream.rx_buf[..]) else { return false, false; }
        stream.rx_buf.clear();
    }
    var scratch: u8[32768] = [0; 32768];
    loop {
        let ready, ok_buf = mux_raw_rx_pop_frame(hpack_idx, out_hdr, out_pay);
        guard ok_buf else { return false, false; }
        if ready { return true, false; }
        guard !signal.aborted else { return false, true; }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(eff_deadline, timeout_ms);
        guard ok_t else { return false, false; }
        let n, aborted = stream_recv_abortable(conn.transport, scratch[..], rem_ms, signal);
        guard !aborted else { return false, true; }
        guard n > 0 && n <= scratch.len && mux_raw_rx_append(hpack_idx, scratch[..n]) else {
            return false, false;
        }
    }
}

fn read_h2_frame_abortable<B>(
    conn:        net::PooledConnection&,
    stream:      client::ResponseStream&,
    timeout_ms:  u32,
    signal:      const client::AbortSignal&,
    out_hdr:     http2::FrameHeader&,
    out_pay:     B&,
    deadline_ns: i64             = 0,
    read_mode:   H2FrameReadMode = H2FrameReadMode.MuxWithQueued,
) -> bool, bool {
    out_pay.clear();
    let hpack_idx: i32 = conn.hpack_slot;
    let local_mf = get_h2_local_max_frame(hpack_idx);
    if read_mode == H2FrameReadMode.MuxWithQueued && stream.rx_buf.len > 0 {
        let priv_ready, priv_ok = try_pop_buffered_h2_frame(stream.rx_buf, out_hdr, out_pay, local_mf);
        guard priv_ok else { return false, false; }
        if priv_ready { return true, false; }
    }
    if read_mode == H2FrameReadMode.MuxWithQueued &&
        hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS && stream.h2_stream_id > 0 {
        let q_ready, q_ok = mux_pop_next_frame_for_stream(hpack_idx, stream.h2_stream_id, out_hdr, out_pay);
        guard q_ok else { return false, false; }
        if q_ready { return true, false; }
    }
    let eff_deadline = if deadline_ns > 0 { deadline_ns } else { wing::calc_body_deadline_ns(timeout_ms) };
    if read_mode != H2FrameReadMode.PrivateBufOnly &&
        hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS {
        return read_h2_mux_raw_frame_abortable(
            conn, stream, hpack_idx, timeout_ms, signal, out_hdr, out_pay, eff_deadline,
        );
    }
    var scratch: u8[32768] = [0; 32768];
    loop {
        let ready, ok_buf = try_pop_buffered_h2_frame(stream.rx_buf, out_hdr, out_pay, local_mf);
        guard ok_buf else { return false, false; }
        if ready { return true, false; }
        guard !signal.aborted else { return false, true; }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(eff_deadline, timeout_ms);
        guard ok_t else { return false, false; }
        let rx_free = if stream.rx_buf.len < stream.rx_buf.cap { stream.rx_buf.cap - stream.rx_buf.len } else { 0 };
        let max_read = min(scratch.len, rx_free);
        guard max_read > 0 && max_read <= scratch.len else { return false, false; }
        let n, aborted = stream_recv_abortable(conn.transport, scratch[..max_read], rem_ms, signal);
        guard !aborted else { return false, true; }
        guard n > 0 && n <= max_read && stream.rx_buf.try_append(scratch[..n]) else { return false, false; }
    }
}

fn read_h2_header_block_abortable(
    conn:        net::PooledConnection&,
    stream:      client::ResponseStream&,
    first_hdr:   const http2::FrameHeader&,
    first_pay:   const u8[:],
    timeout_ms:  u32,
    signal:      const client::AbortSignal&,
    out_frag:    u8[..32768]&,
    deadline_ns: i64 = 0,
) -> bool, bool {
    out_frag.clear();
    let head_part, ok_strip = strip_h2_headers_fragment(first_hdr.flags, first_pay);
    guard ok_strip && out_frag.try_append(head_part) else { return false, false; }
    if (first_hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return true, false;
    }
    var cont_frames: u32 = 0;
    var cont_hdr = http2::FrameHeader { .. };
    var cont_pay: u8[..32768] = [];
    loop {
        cont_frames += 1;
        guard cont_frames <= H2_STREAM_MAX_CONT_FRAMES else { return false, false; }
        let ok_f, aborted = read_h2_frame_abortable(
            conn, stream, timeout_ms, signal, cont_hdr, cont_pay, deadline_ns,
            H2FrameReadMode.MuxRawOnly,
        );
        guard !aborted else { return false, true; }
        guard ok_f && cont_hdr.frame_type == rfc::H2_FRAME_CONTINUATION &&
            cont_hdr.stream_id == first_hdr.stream_id &&
            (cont_pay.len > 0 || (cont_hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0) &&
            out_frag.try_append(cont_pay[..]) else {
            return false, false;
        }
        if (cont_hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
            return true, false;
        }
    }
}

fn process_h2_initial_headers_frame(
    conn:        net::PooledConnection&,
    hdr:         const http2::FrameHeader&,
    pay:         const u8[:],
    hpack_dec:   http2::DynamicTable&,
    timeout_ms:  u32,
    signal:      const client::AbortSignal&,
    out_stream:  client::ResponseStream&,
    deadline_ns: i64 = 0,
) -> bool, http::Error {
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 stream reset by peer");
    }
    guard hdr.frame_type == rfc::H2_FRAME_HEADERS else {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "unexpected HTTP/2 frame before headers");
    }
    var frag: u8[..32768] = [];
    let ok_blk, ab_blk = read_h2_header_block_abortable(
        conn, out_stream, hdr, pay, timeout_ms, signal, frag, deadline_ns,
    );
    guard !ab_blk else { return false, make_abort_error(signal); }
    guard ok_blk else {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "malformed HTTP/2 header block");
    }
    let is_interim, ok_dec = decode_h2_initial_headers_into_stream(hdr.flags, frag[..], hpack_dec, out_stream);
    guard ok_dec else {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "invalid HTTP/2 response headers");
    }
    return is_interim, http::Error { .. };
}

inline fn should_mux_queue_other_stream_frame(
    conn: const net::PooledConnection&,
    hdr:  const http2::FrameHeader&,
) -> bool {
    guard (hdr.stream_id & 1) == 1 && hdr.stream_id < conn.next_h2_stream_id else {
        return false;
    }
    return hdr.frame_type == rfc::H2_FRAME_HEADERS ||
        hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE ||
        hdr.frame_type == rfc::H2_FRAME_CONTINUATION ||
        hdr.frame_type == rfc::H2_FRAME_DATA ||
        hdr.frame_type == rfc::H2_FRAME_RST_STREAM;
}

fn wait_h2_response_headers_abortable(
    conn:       net::PooledConnection&,
    hpack_idx:  i32,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    var interim_count: i32 = 0;
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..32768] = [];
    loop {
        let ok_f, aborted = read_h2_frame_abortable(
            conn, out_stream, timeout_ms, signal, hdr, pay, deadline_ns,
        );
        guard !aborted else { return make_abort_error(signal); }
        guard ok_f else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed reading HTTP/2 response headers");
        }
        if hdr.stream_id == 0 {
            guard handle_h2_stream_control_frame(hdr, pay[..], conn, hpack_enc, out_stream) else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 control frame error");
            }
            continue;
        }
        if hdr.stream_id != out_stream.h2_stream_id {
            let queued = !should_mux_queue_other_stream_frame(conn, hdr) ||
                mux_queue_other_stream_frame(hpack_idx, hdr, pay[..]);
            guard queued else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 mux queue overflow");
            }
            continue;
        }
        let is_interim, hdr_err = process_h2_initial_headers_frame(
            conn, hdr, pay[..], hpack_dec, timeout_ms, signal, out_stream, deadline_ns,
        );
        guard http::ok(hdr_err) else { return hdr_err; }
        if !is_interim { return http::Error { .. }; }
        interim_count += 1;
        guard interim_count <= 5 else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "excessive HTTP/2 1xx interim responses");
        }
    }
}

inline fn adjust_stream_window_for_settings(old_init: u32, new_init: u32, stream_win: i64&) -> bool {
    guard new_init != old_init else { return true; }
    let delta = (new_init as i64) - old_init;
    let next_win = stream_win + delta;
    guard next_win <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    stream_win = next_win;
    return true;
}

fn pump_h2_stream_send_window_abortable(
    conn:       net::PooledConnection&,
    hpack_idx:  i32,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
    stream_win: i64&,
    wr_dl:      i64 = 0,
) -> http::Error {
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..32768] = [];
    let read_dl = wing::calc_body_deadline_ns(timeout_ms);
    let deadline_ns = if wr_dl > 0 { min(read_dl, wr_dl) } else { read_dl };
    while conn.h2_peer_conn_send_window <= 0 || stream_win <= 0 {
        guard !signal.aborted else { return make_abort_error(signal); }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(deadline_ns, timeout_ms);
        guard ok_t else {
            return http::make_error(rfc::STATUS_GATEWAY_TIMEOUT, "stream", "HTTP/2 send window timeout");
        }
        let ok_f, aborted = read_h2_frame_abortable(
            conn, out_stream, rem_ms, signal, hdr, pay, deadline_ns, H2FrameReadMode.MuxRawOnly,
        );
        guard !aborted else { return make_abort_error(signal); }
        guard ok_f else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 peer stalled send window");
        }
        if hdr.stream_id == 0 {
            let old_init = conn.h2_peer_initial_window_size;
            guard handle_h2_stream_control_frame(hdr, pay[..], conn, hpack_enc, out_stream) else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 control frame error");
            }
            if out_stream.h2_saw_goaway {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 peer sent GOAWAY during upload");
            }
            let new_init = conn.h2_peer_initial_window_size;
            guard hdr.frame_type != rfc::H2_FRAME_SETTINGS ||
                adjust_stream_window_for_settings(old_init, new_init, stream_win) else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 SETTINGS window overflow");
            }
            continue;
        }
        if hdr.stream_id == out_stream.h2_stream_id && hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && pay.len == 4 {
            let inc = (goose_core::read_be_u32(pay[..], 0) & 0x7FFFFFFF) as i64;
            guard inc > 0 && stream_win <= 2147483647 - inc else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 invalid stream WINDOW_UPDATE");
            }
            stream_win += inc;
        } else if hdr.stream_id == out_stream.h2_stream_id && hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 stream reset during upload");
        } else if should_mux_queue_other_stream_frame(conn, hdr) {
            guard mux_queue_other_stream_frame(hpack_idx, hdr, pay[..]) else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 mux queue overflow");
            }
        }
    }
    return http::Error { .. };
}

fn send_h2_stream_body_abortable(
    conn:              net::PooledConnection&,
    hpack_idx:         i32,
    stream_id:         u32,
    body:              const u8[:],
    timeout_ms:        u32,
    wr_dl:             i64,
    signal:            const client::AbortSignal&,
    out_stream:        client::ResponseStream&,
    end_stream_at_eof: bool,
) -> http::Error {
    guard ensure_h2_mux_slot(hpack_idx) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "invalid HPACK slot");
    }
    var stream_win: i64 = goose_core::add_sat_i64(
        conn.h2_peer_initial_window_size, mux_take_stream_window(hpack_idx, stream_id),
    );
    let body_n = body.len;
    var data_frame: u8[..65536] = [];
    var sent_off:   i64         = 0;
    while sent_off >= 0 && sent_off < body_n {
        guard !signal.aborted else { return make_abort_error(signal); }
        if conn.h2_peer_conn_send_window <= 0 || stream_win <= 0 {
            let w_err = pump_h2_stream_send_window_abortable(
                conn, hpack_idx, timeout_ms, signal, out_stream, stream_win, wr_dl,
            );
            guard http::ok(w_err) else { return w_err; }
        }
        guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "invalid HPACK slot");
        }
        let max_f = g_h2_mux_peer_max_frame[hpack_idx] as i64;
        let max_cap = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 65520);
        let avail_win = min(conn.h2_peer_conn_send_window, stream_win);
        let chunk_len = min(body_n - sent_off, min(avail_win, max_cap));
        let sent_end = sent_off + chunk_len;
        guard chunk_len > 0 && sent_end >= sent_off && sent_end <= body.len else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 flow control underflow");
        }
        let send_fin = end_stream_at_eof && sent_end >= body_n;
        data_frame.clear();
        let data_chunk = body[sent_off..sent_end];
        guard wire::encode_data_frame(stream_id, data_chunk, send_fin, data_frame) &&
            send_all_deadline(conn.transport, data_frame[..], wr_dl) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/2 request data");
        }
        conn.h2_peer_conn_send_window = if chunk_len < conn.h2_peer_conn_send_window {
            conn.h2_peer_conn_send_window - chunk_len
        } else {
            0
        };
        stream_win = if chunk_len < stream_win { stream_win - chunk_len } else { 0 };
        sent_off = sent_end;
    }
    return http::Error { .. };
}

fn open_h2_response_stream(
    session:    client::Session&,
    conn:       net::PooledConnection&,
    ctx:        const RequestExecutionContext&,
    url_val:    const url::Url&,
    is_https:   bool,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    let stream_id = conn.next_h2_stream_id;
    guard stream_id > 0 && stream_id <= rfc::H2_MAX_STREAM_ID && (stream_id & 1) == 1 else {
        conn.no_new_exchanges = true;
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 stream ID exhausted");
    }
    let hpack_idx, is_new = net::acquire_hpack_slot_id(conn);
    guard ensure_h2_mux_slot(hpack_idx) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HPACK slot exhausted");
    }
    if is_new {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);

    var hop_hdrs = http::HeaderMap { .. };
    var unframed_body: u8[>..] = [];
    var req_trailers = http::HeaderMap { .. };
    if ctx.body_prechunked {
        guard prepare_unframed_h2_h3_request(
            ctx.headers, ctx.body[..], true, hop_hdrs, unframed_body, req_trailers,
        ) else {
            return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "malformed prechunked HTTP/2 body");
        }
    }
    let eff_body = if ctx.body_prechunked { unframed_body[..] } else { ctx.body[..] };
    let has_trailers = ctx.body_prechunked && req_trailers.entries.len > 0;
    let end_at_headers = eff_body.len == 0 && !has_trailers;

    var hdr_wire: u8[..65536] = [];
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "invalid HPACK slot");
    }
    let peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
    let ok_hdrs = if ctx.body_prechunked {
        encode_h2_headers_block(
            ctx.current_method[..], url_val, is_https, hop_hdrs, hpack_enc, stream_id,
            end_at_headers, !conn.h2_preface_sent, hdr_wire, peer_mf, shaping.h2,
        )
    } else {
        encode_h2_headers_block(
            ctx.current_method[..], url_val, is_https, ctx.headers, hpack_enc, stream_id,
            end_at_headers, !conn.h2_preface_sent, hdr_wire, peer_mf, shaping.h2,
        )
    };
    guard ok_hdrs else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "failed to encode HTTP/2 request headers");
    }
    guard !signal.aborted else { return make_abort_error(signal); }
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, hdr_wire[..], wr_dl) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/2 request headers");
    }
    mark_client_h2_preface_sent(conn, hpack_idx, shaping.h2);
    let next_sid = goose_core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    if conn.rx_buf.len > 0 {
        guard mux_raw_rx_append(hpack_idx, conn.rx_buf[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 rx buffer overflow");
        }
        conn.rx_buf.clear();
    }
    if session.h3_session_tag == 0 {
        session.h3_session_tag = client::alloc_client_session_tag();
    }
    out_stream.session_tag = session.h3_session_tag;
    out_stream.proto = client::ResponseStreamProto.Http2;
    out_stream.framing = client::ResponseBodyFraming.Http2Stream;
    out_stream.h2_stream_id = stream_id;
    out_stream.h2_is_head = ctx.current_method[..].eq_ascii_fold(rfc::METHOD_HEAD);
    out_stream.keep_alive = true;
    let _ = out_stream.protocol.try_set("HTTP/2");

    if eff_body.len > 0 {
        let b_err = send_h2_stream_body_abortable(
            conn, hpack_idx, stream_id, eff_body, timeout_ms, wr_dl, signal, out_stream, !has_trailers,
        );
        guard http::ok(b_err) else { return b_err; }
    }
    if has_trailers {
        var tr_wire: u8[..65536] = [];
        guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "invalid HPACK slot");
        }
        let tr_peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
        guard send_h2_trailers_block(hpack_enc, stream_id, req_trailers, tr_peer_mf, tr_wire) &&
            send_all_deadline(conn.transport, tr_wire[..], wr_dl) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/2 trailers");
        }
    }
    return wait_h2_response_headers_abortable(conn, hpack_idx, timeout_ms, signal, out_stream);
}

fn read_h1_fixed_chunk(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    let cl_u64 = max(0, stream.content_length) as u64;
    let rem_u64 = goose_core::sub_sat_u64(cl_u64, stream.bytes_read);
    if rem_u64 == 0 {
        stream.completed = true;
        return 0, client::ResponseStreamReadStatus.Eof;
    }
    let want = min(dst.len as u64, rem_u64) as i64;
    guard want > 0 && want <= dst.len else { return 0, client::ResponseStreamReadStatus.Error; }
    if stream.rx_buf.len > 0 {
        let take = min(stream.rx_buf.len, want);
        guard take > 0 && take <= stream.rx_buf.len else {
            return 0, client::ResponseStreamReadStatus.Error;
        }
        core::copy_bytes_fast(dst, 0, stream.rx_buf[..take]);
        stream.rx_buf.compact_wire_buffer(take);
        guard stream_record_body_bytes(stream, take) else {
            return 0, client::ResponseStreamReadStatus.Error;
        }
        if stream.bytes_read >= cl_u64 { stream.completed = true; }
        return take, client::ResponseStreamReadStatus.Data;
    }
    let n, aborted = stream_recv_abortable(conn.transport, dst[..want], stream.read_timeout_ms, signal);
    guard !aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
    guard n > 0 else { return 0, client::ResponseStreamReadStatus.Error; }
    guard stream_record_body_bytes(stream, n) else {
        return 0, client::ResponseStreamReadStatus.Error;
    }
    if stream.bytes_read >= cl_u64 { stream.completed = true; }
    return n, client::ResponseStreamReadStatus.Data;
}

fn pump_buffered_h1_chunked(
    stream:   client::ResponseStream&,
    dst:      u8[:],
    max_emit: i64,
) -> i64, client::ResponseStreamReadStatus, bool {
    let before = stream.decoded_buf.len;
    let consumed, ok_dec = client::feed_chunked_stream(
        stream.chunk_decoder, stream.rx_buf[..], stream.decoded_buf, max_emit,
    );
    guard ok_dec else { return 0, client::ResponseStreamReadStatus.Error, true; }
    if consumed > 0 { stream.rx_buf.compact_wire_buffer(consumed); }
    let emitted = goose_core::sub_sat_i64(stream.decoded_buf.len, before);
    guard stream_record_body_bytes(stream, emitted) else {
        return 0, client::ResponseStreamReadStatus.Error, true;
    }
    if client::is_complete(stream.chunk_decoder) {
        http::append_all_headers(stream.chunk_decoder.trailers, stream.trailers);
        stream.completed = true;
    }
    let copied = stream_drain_decoded_buf(stream, dst);
    if copied > 0 { return copied, client::ResponseStreamReadStatus.Data, true; }
    if stream.completed { return 0, client::ResponseStreamReadStatus.Eof, true; }
    return 0, client::ResponseStreamReadStatus.Data, false;
}

fn read_h1_chunked_chunk(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    var scratch: u8[4096] = [0; 4096];
    let max_emit = min(dst.len, stream.decoded_buf.cap);
    loop {
        if stream.rx_buf.len > 0 {
            let n, st, done = pump_buffered_h1_chunked(stream, dst, max_emit);
            if done { return n, st; }
        }
        let n, aborted = stream_recv_abortable(conn.transport, scratch[..], stream.read_timeout_ms, signal);
        guard !aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
        guard n > 0 && n <= scratch.len && stream.rx_buf.try_append(scratch[..n]) else {
            return 0, client::ResponseStreamReadStatus.Error;
        }
    }
}

fn read_h1_eof_chunk(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    if stream.rx_buf.len > 0 {
        let take = min(stream.rx_buf.len, dst.len);
        guard take >= 0 && take <= stream.rx_buf.len else {
            return 0, client::ResponseStreamReadStatus.Error;
        }
        core::copy_bytes_fast(dst, 0, stream.rx_buf[..take]);
        stream.rx_buf.compact_wire_buffer(take);
        guard stream_record_body_bytes(stream, take) else {
            return 0, client::ResponseStreamReadStatus.Error;
        }
        return take, client::ResponseStreamReadStatus.Data;
    }
    let n, aborted = stream_recv_abortable(conn.transport, dst, stream.read_timeout_ms, signal);
    guard !aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
    if n == 0 {
        stream.completed = true;
        return 0, client::ResponseStreamReadStatus.Eof;
    }
    guard n > 0 && stream_record_body_bytes(stream, n) else {
        return 0, client::ResponseStreamReadStatus.Error;
    }
    return n, client::ResponseStreamReadStatus.Data;
}

inline fn h2_stream_content_length_ok(stream: const client::ResponseStream&, is_end: bool) -> bool {
    if stream.h2_is_head || rfc::is_empty_body_status(stream.status_code) || stream.content_length < 0 {
        return true;
    }
    let expected = stream.content_length as! u64;
    if is_end {
        return stream.bytes_read == expected;
    }
    return stream.bytes_read <= expected;
}

fn apply_h2_stream_data_frame(
    conn:   net::PooledConnection&,
    hdr:    const http2::FrameHeader&,
    pay:    const u8[:],
    stream: client::ResponseStream&,
) -> bool {
    let data, ok_d = strip_h2_data_payload(hdr.flags, pay);
    let is_end = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard ok_d && stream_record_body_bytes(stream, data.len) &&
        h2_stream_content_length_ok(stream, is_end) else {
        stream.h2_retire_conn = true;
        return false;
    }
    if data.len > 0 {
        let free_cap = goose_core::sub_sat_i64(stream.decoded_buf.cap, stream.decoded_buf.len);
        if data.len <= free_cap {
            guard stream.decoded_buf.try_append(data) else { return false; }
        } else {
            if free_cap > 0 && free_cap < data.len {
                guard stream.decoded_buf.try_append(data[..free_cap]) else { return false; }
                stream_push_h2_spill(stream.session_tag, stream.conn_id, stream.h2_stream_id, data[free_cap..]);
            } else {
                stream_push_h2_spill(stream.session_tag, stream.conn_id, stream.h2_stream_id, data);
            }
        }
    }
    if hdr.length > 0 {
        stream.h2_pending_conn_wu = goose_core::add_sat_u32(stream.h2_pending_conn_wu, hdr.length);
        stream.h2_pending_strm_wu = goose_core::add_sat_u32(stream.h2_pending_strm_wu, hdr.length);
    }
    if is_end {
        stream.completed = true;
    }
    return flush_h2_stream_window_updates(conn, stream);
}

fn handle_h2_body_stream_frame(
    conn:      net::PooledConnection&,
    hdr:       const http2::FrameHeader&,
    pay:       const u8[:],
    hpack_dec: http2::DynamicTable&,
    stream:    client::ResponseStream&,
    dst:       u8[:],
    signal:    const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus, bool {
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        guard apply_h2_stream_data_frame(conn, hdr, pay, stream) else {
            return 0, client::ResponseStreamReadStatus.Error, true;
        }
        let copied = stream_drain_decoded_buf(stream, dst);
        if copied > 0 { return copied, client::ResponseStreamReadStatus.Data, true; }
        if stream.completed { return 0, client::ResponseStreamReadStatus.Eof, true; }
        return 0, client::ResponseStreamReadStatus.Data, false;
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        var frag: u8[..32768] = [];
        let ok_blk, ab_blk = read_h2_header_block_abortable(
            conn, stream, hdr, pay, stream.read_timeout_ms, signal, frag,
        );
        guard !ab_blk else { return 0, client::ResponseStreamReadStatus.Aborted, true; }
        var pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        let derr = wire::decode_hpack_to_map(hpack_dec, frag[..], pseudo, stream.trailers, 65535, true);
        let is_end = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        guard ok_blk && derr == rfc::H2_ERR_NO_ERROR && !pseudo.has_status && is_end &&
            h2_stream_content_length_ok(stream, true) else {
            stream.h2_retire_conn = true;
            return 0, client::ResponseStreamReadStatus.Error, true;
        }
        stream.completed = true;
        return 0, client::ResponseStreamReadStatus.Eof, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        return 0, client::ResponseStreamReadStatus.Error, true;
    }
    return 0, client::ResponseStreamReadStatus.Data, false;
}

fn read_h2_body_chunk(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    let hpack_idx, _ = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 else { return 0, client::ResponseStreamReadStatus.Error; }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let deadline_ns = wing::calc_body_deadline_ns(stream.read_timeout_ms);
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..32768] = [];
    loop {
        let ok_f, aborted = read_h2_frame_abortable(
            conn, stream, stream.read_timeout_ms, signal, hdr, pay, deadline_ns,
        );
        guard !aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
        guard ok_f else { return 0, client::ResponseStreamReadStatus.Error; }
        if hdr.stream_id == 0 {
            guard handle_h2_stream_control_frame(hdr, pay[..], conn, hpack_enc, stream) else {
                return 0, client::ResponseStreamReadStatus.Error;
            }
            continue;
        }
        if hdr.stream_id != stream.h2_stream_id {
            let queued = !should_mux_queue_other_stream_frame(conn, hdr) ||
                mux_queue_other_stream_frame(hpack_idx, hdr, pay[..]);
            guard queued else { return 0, client::ResponseStreamReadStatus.Error; }
            continue;
        }
        let n, st, done = handle_h2_body_stream_frame(conn, hdr, pay[..], hpack_dec, stream, dst, signal);
        if done { return n, st; }
    }
}

fn close_h3_response_stream(stream: client::ResponseStream&) {
    let s_idx = stream.h3_slot_idx;
    guard s_idx >= 0 && s_idx < g_h3_ep_pool.len && is_live_h3_ep_slot(s_idx, stream.h3_slot_gen) else {
        return;
    }
    let slot .= g_h3_ep_pool[s_idx].value;
    if slot.in_use > 0 {
        slot.in_use -= 1;
    }
    if !stream.completed || stream.aborted {
        retire_h3_ep_stream(s_idx, stream.h3_slot_gen, stream.h3_stream_id);
    }
}

fn close_redirect_hop_stream(session: client::Session&, stream: client::ResponseStream&) {
    guard stream.active else { return; }
    let conn_id = stream.conn_id;
    stream.active = false;
    stream.conn_id = -1;
    if stream.proto == client::ResponseStreamProto.Http3 {
        close_h3_response_stream(stream);
        return;
    }
    let owner_tag = if stream.session_tag > 0 { stream.session_tag } else { session.h3_session_tag };
    stream_clear_h2_spill(owner_tag, conn_id, stream.h2_stream_id);
    guard conn_id >= 0 else { return; }
    let c_idx = session.pool.find_connection_index(conn_id);
    if c_idx >= 0 && c_idx < session.pool.conns.len && stream.proto == client::ResponseStreamProto.Http2 {
        let conn .= session.pool.conns[c_idx];
        if !stream.completed || stream.aborted {
            send_h2_rst_cancel(conn, stream.h2_stream_id);
        }
        let can_reuse = !stream.h2_saw_goaway && !stream.h2_retire_conn && !conn.no_new_exchanges &&
            conn.rx_buf.try_set(stream.rx_buf[..]);
        if can_reuse {
            let now_ns = goose_core::mul_sat_i64(client::effective_clock_us(session), 1000);
            session.pool.release_connection(conn_id, now_ns);
            return;
        }
    }
    session.pool.close_pooled_connection(conn_id);
}

fn copy_h3_unread_slice(
    slot:   H3PooledEndpointSlot&,
    stream: client::ResponseStream&,
    dst:    u8[:],
) -> i64, bool {
    let body_slice, ok_b = http3::get_response_body(slot.h3_conn, stream.h3_stream_id);
    let b_off = stream.h3_body_off;
    guard ok_b && b_off >= 0 && b_off < body_slice.len else {
        return 0, true;
    }
    let avail = body_slice.len - b_off;
    let take = min(avail, dst.len);
    let end_off = b_off + take;
    guard take > 0 && end_off >= b_off && end_off <= body_slice.len else { return 0, true; }
    guard stream_record_body_bytes(stream, take) else { return 0, false; }
    let unread = body_slice[b_off..end_off];
    core::copy_bytes_fast(dst, 0, unread);
    stream.h3_body_off = end_off;
    if stream.h3_body_off >= body_slice.len && body_slice.len >= 32768 {
        var drained: u8[>..] = [];
        let _ = http3::drain_response_body(slot.h3_conn, stream.h3_stream_id, drained);
        stream.h3_body_off = 0;
    }
    return take, true;
}

fn read_h3_body_chunk(
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    let s_idx = stream.h3_slot_idx;
    guard s_idx >= 0 && s_idx < g_h3_ep_pool.len && is_live_h3_ep_slot(s_idx, stream.h3_slot_gen) else {
        return 0, client::ResponseStreamReadStatus.Error;
    }
    let slot .= g_h3_ep_pool[s_idx].value;
    let deadline_ns = wing::calc_body_deadline_ns(stream.read_timeout_ms);
    let max_cap: i64 = if stream.max_body_bytes > 0 && stream.max_body_bytes <= 0x7FFFFFFFFFFFFFFF {
        stream.max_body_bytes as! i64
    } else {
        0x7FFFFFFFFFFFFFFF
    };
    loop {
        guard !signal.aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
        let n, ok_rec = copy_h3_unread_slice(slot, stream, dst);
        guard ok_rec else {
            h3_ep_close_slot(s_idx);
            return 0, client::ResponseStreamReadStatus.Error;
        }
        if n > 0 {
            slot.last_used_ns = core::sim_now_ns();
            return n, client::ResponseStreamReadStatus.Data;
        }
        let done, ok_lim = h3_ep_is_stream_complete(slot.h3_conn, stream.h3_stream_id, stream.h3_is_head, max_cap);
        guard ok_lim else {
            h3_ep_close_slot(s_idx);
            return 0, client::ResponseStreamReadStatus.Error;
        }
        if done {
            let _ = http3::copy_stream_trailers(slot.h3_conn, stream.h3_stream_id, stream.trailers);
            stream.completed = true;
            return 0, client::ResponseStreamReadStatus.Eof;
        }
        let now_ns = core::sim_now_ns();
        guard now_ns < deadline_ns else {
            h3_ep_close_slot(s_idx);
            return 0, client::ResponseStreamReadStatus.Error;
        }
        let slice_ns = (STREAM_ABORT_POLL_SLICE_MS as i64) * 1000000;
        let slice_dl = if now_ns <= goose_core::I64_MAX - slice_ns { now_ns + slice_ns } else { goose_core::I64_MAX };
        let step_dl = min(deadline_ns, slice_dl);
        guard h3_ep_step_io(slot, step_dl, stream.h3_stream_id, true) else {
            h3_ep_close_slot(s_idx);
            return 0, client::ResponseStreamReadStatus.Error;
        }
    }
}

fn populate_opened_h3_stream(
    session:    client::Session&,
    slot_idx:   i64,
    slot_gen:   u64,
    slot:       H3PooledEndpointSlot&,
    q_sid:      u64,
    is_head:    bool,
    sc:         i32,
    out_stream: client::ResponseStream&,
) -> http::Error {
    out_stream.proto = client::ResponseStreamProto.Http3;
    out_stream.framing = client::ResponseBodyFraming.Http3Stream;
    out_stream.h3_slot_idx = slot_idx;
    out_stream.h3_slot_gen = slot_gen;
    out_stream.h3_stream_id = q_sid;
    out_stream.h3_is_head = is_head;
    out_stream.keep_alive = true;
    out_stream.status_code = sc;
    let _ = out_stream.protocol.try_set("HTTP/3");
    let _ = http3::copy_stream_headers(slot.h3_conn, q_sid, out_stream.headers);
    let max_cap: i64 = if out_stream.max_body_bytes > 0 && out_stream.max_body_bytes <= 0x7FFFFFFFFFFFFFFF {
        out_stream.max_body_bytes as! i64
    } else {
        0x7FFFFFFFFFFFFFFF
    };
    let done, ok_lim = h3_ep_is_stream_complete(slot.h3_conn, q_sid, is_head, max_cap);
    guard ok_lim else {
        return http::make_error(rfc::STATUS_CONTENT_TOO_LARGE, "http3", "response body exceeds limit");
    }
    if done {
        let body_slice, ok_b = http3::get_response_body(slot.h3_conn, q_sid);
        if !ok_b || body_slice.len == 0 {
            let _ = http3::copy_stream_trailers(slot.h3_conn, q_sid, out_stream.trailers);
            out_stream.completed = true;
        }
    }
    let _ = session.last_remote_ip.try_set(slot.peer_ip[..]);
    session.last_tls_used = true;
    let _ = session.last_tls_alpn.try_set("h3");
    slot.last_used_ns = core::sim_now_ns();
    slot.in_use = goose_core::add_sat_i64(slot.in_use, 1) as i32;
    return http::Error { .. };
}

fn open_h3_response_stream_with_slot(
    session:    client::Session&,
    ctx:        const RequestExecutionContext&,
    url_val:    const url::Url&,
    slot_idx:   i64,
    slot_gen:   u64,
    slot:       H3PooledEndpointSlot&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error, u64, bool, bool {
    let q_sid, ok_qs = quic::quic_endpoint_open_bidi_stream(slot.qep, slot.conn_id);
    let h_sid, ok_hs = http3::open_request_stream(slot.h3_conn);
    guard ok_qs && ok_hs && q_sid == h_sid else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "failed to open HTTP/3 request stream"), 0, false, true;
    }
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    if signal.aborted {
        return make_abort_error(signal), q_sid, true, false;
    }
    guard h3_ep_send_request_stream(slot, q_sid, ctx, url_val, deadline_ns) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "failed to send HTTP/3 request"), q_sid, true, true;
    }
    let is_head = ctx.current_method[..].eq_ascii_fold(rfc::METHOD_HEAD);
    loop {
        if signal.aborted {
            return make_abort_error(signal), q_sid, true, false;
        }
        let sc, has_sc = http3::get_status_code(slot.h3_conn, q_sid);
        if has_sc && (sc >= 200 || sc == rfc::STATUS_SWITCHING_PROTOCOLS) {
            let pop_err = populate_opened_h3_stream(session, slot_idx, slot_gen, slot, q_sid, is_head, sc, out_stream);
            if !http::ok(pop_err) {
                return pop_err, q_sid, true, true;
            }
            return pop_err, q_sid, false, false;
        }
        let now_ns = core::sim_now_ns();
        guard now_ns < deadline_ns else {
            return http::make_error(
                rfc::STATUS_GATEWAY_TIMEOUT, "http3", "HTTP/3 response header timeout",
            ), q_sid, true, true;
        }
        let slice_ns = (STREAM_ABORT_POLL_SLICE_MS as i64) * 1000000;
        let slice_dl = if now_ns <= goose_core::I64_MAX - slice_ns { now_ns + slice_ns } else { goose_core::I64_MAX };
        let step_dl = min(deadline_ns, slice_dl);
        guard h3_ep_step_io(slot, step_dl, q_sid, true) else {
            return http::make_error(
                rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 stream receive failed",
            ), q_sid, true, true;
        }
    }
}

fn open_h3_response_stream(
    session:    client::Session&,
    ctx:        const RequestExecutionContext&,
    url_val:    const url::Url&,
    slot_idx:   i64,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 endpoint inactive");
    }
    let slot_gen = g_h3_ep_pool[slot_idx].molt.generation;
    let err, q_sid, should_retire, should_close = open_h3_response_stream_with_slot(
        session, ctx, url_val, slot_idx, slot_gen, g_h3_ep_pool[slot_idx].value, timeout_ms, signal, out_stream,
    );
    if should_retire {
        retire_h3_ep_stream(slot_idx, slot_gen, q_sid);
    }
    if should_close {
        h3_ep_close_slot(slot_idx);
    }
    return err;
}

fn try_acquire_stream_h3_slot(
    session:     client::Session&,
    ctx:         const RequestExecutionContext&,
    url_val:     const url::Url&,
    proxy_chain: const net::ProxyChain&,
    now_sec:     i64,
    signal:      const client::AbortSignal&,
) -> i64, bool, http::Error {
    var origin_buf: u8[..280] = [];
    guard format_url_origin(url_val, origin_buf) else { return -1, false, http::Error { .. }; }
    var h3_ep = http::AltSvcEndpoint { .. };
    let has_h3 = session.altsvc.lookup_h3(origin_buf[..], now_sec, h3_ep);
    let is_https = url_val.is_secure_scheme();
    let eff_port = url_val.effective_port();
    let port_num = if eff_port > 0 && eff_port <= 65535 { eff_port as u16 } else { 443 as u16 };
    let target_h3 = if has_h3 { h3_ep } else { http::AltSvcEndpoint { port: port_num, .. } };
    let hs_tmo_ms = calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, 0);

    let iso_hash = h3_hash_isolation(session, ctx, url_val.hostname());
    if session.http3_only {
        guard proxy_chain.is_direct && is_https && tls::quic_tls_backend_available(session.tls_backend) else {
            return -1, true, http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 unavailable under proxy/TLS");
        }
        let slot_idx, st = h3_begin_pooled_or_race(
            session, url_val, origin_buf[..], target_h3, now_sec, hs_tmo_ms, 0, iso_hash,
        );
        guard slot_idx >= 0 else {
            return -1, true, http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 handshake failed");
        }
        if st == 0 {
            let dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(hs_tmo_ms, 1000000));
            let est, _ = h3_ep_drive_handshake_until(slot_idx, dl);
            if !est {
                h3_ep_close_slot(slot_idx);
                return -1, true, http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 handshake failed");
            }
        }
        return slot_idx, true, http::Error { .. };
    }

    guard !signal.aborted else { return -1, true, make_abort_error(signal); }
    guard proxy_chain.is_direct && is_https && session.enable_protocol_racing &&
        tls::quic_tls_backend_available(session.tls_backend) &&
        (has_h3 || has_pooled_h3_endpoint(session, origin_buf[..], now_sec, iso_hash)) else {
        return -1, false, http::Error { .. };
    }
    let delay_ms = max(session.quic_race_delay_ms, 0);
    let race_dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(delay_ms, 1000000));
    let slot_idx, st = h3_begin_pooled_or_race(
        session, url_val, origin_buf[..], target_h3, now_sec, hs_tmo_ms, race_dl, iso_hash,
    );
    if st == 1 && slot_idx >= 0 {
        return slot_idx, true, http::Error { .. };
    }
    if slot_idx >= 0 { h3_ep_close_slot(slot_idx); }
    session.altsvc.record_failure(origin_buf[..], now_sec);
    return -1, false, http::Error { .. };
}

fn open_single_stream_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    url_val:     const url::Url&,
    proxy_url:   const u8[:],
    proxy_chain: const net::ProxyChain&,
    now_us:      i64,
    signal:      const client::AbortSignal&,
    out_stream:  client::ResponseStream&,
) -> http::Error {
    let now_ns = goose_core::mul_sat_i64(now_us, 1000);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    let read_tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    out_stream.read_timeout_ms = read_tmo;
    out_stream.max_body_bytes = if session.unlimited_response_stream {
        0
    } else if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    let _ = out_stream.effective_url.try_set(url_val.href[..]);

    let h3_t0 = core::sim_now_ns();
    let h3_slot, used_h3, h3_err = try_acquire_stream_h3_slot(session, ctx, url_val, proxy_chain, now_sec, signal);
    if used_h3 {
        guard http::ok(h3_err) else { return h3_err; }
        let h3_d_us = div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), h3_t0), 1000);
        ctx.timings.ssl_us = goose_core::add_sat_i64(ctx.timings.ssl_us, h3_d_us);
        let h3_w0 = core::sim_now_ns();
        let o_err = open_h3_response_stream(session, ctx, url_val, h3_slot, read_tmo, signal, out_stream);
        guard http::ok(o_err) else { return o_err; }
        ctx.timings.wait_us = goose_core::add_sat_i64(
            ctx.timings.wait_us, div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), h3_w0), 1000),
        );
        out_stream.active = true;
        return http::Error { .. };
    }

    let dial_t0 = core::sim_now_ns();
    let conn_id, dial_err = acquire_stream_pooled_conn_with_ctx(
        session, ctx, url_val, proxy_url, proxy_chain, now_sec, now_ms, now_ns, signal,
    );
    guard http::ok(dial_err) else { return dial_err; }
    let dial_us = div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), dial_t0), 1000);
    var committed = false;
    defer if !committed {
        session.pool.close_pooled_connection(conn_id);
        out_stream = client::ResponseStream { .. };
    };
    guard !signal.aborted else { return make_abort_error(signal); }
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "connection lost after dial");
    }
    let conn .= session.pool.conns[c_idx];
    record_session_transport_meta(session, conn);
    if session.last_tls_used {
        ctx.timings.ssl_us = goose_core::add_sat_i64(ctx.timings.ssl_us, dial_us);
    } else {
        ctx.timings.connect_us = goose_core::add_sat_i64(ctx.timings.connect_us, dial_us);
    }
    let wait_t0 = core::sim_now_ns();
    let head_err = if conn.protocol == net::NegotiatedProtocol.Http2 {
        open_h2_response_stream(session, conn, ctx, url_val, url_val.is_secure_scheme(), read_tmo, signal, out_stream)
    } else {
        open_h1_response_stream(session, conn, ctx, url_val, read_tmo, signal, out_stream)
    };
    guard http::ok(head_err) else { return head_err; }
    ctx.timings.wait_us = goose_core::add_sat_i64(
        ctx.timings.wait_us, div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), wait_t0), 1000),
    );
    if session.h3_session_tag == 0 {
        session.h3_session_tag = client::alloc_client_session_tag();
    }
    out_stream.session_tag = session.h3_session_tag;
    out_stream.conn_id = conn_id;
    out_stream.active = true;
    committed = true;
    return http::Error { .. };
}

fn step_stream_pipeline_hop(
    session:    client::Session&,
    ctx:        RequestExecutionContext&,
    url_val:    url::Url&,
    proxy_url:  u8[..256]&,
    signal:     const client::AbortSignal&,
    noop:       wire::NoOpStage&,
    out_stream: client::ResponseStream&,
) -> bool, http::Error {
    let hop_us = client::effective_clock_us(session);
    let hop_sec = div_euclid(hop_us, 1000000);
    let safe_method = rfc::is_safe_http_method(ctx.current_method[..]);
    var samesite_eval = cookie::SameSiteCookieContext { .. };
    var pre_resp = http::Response { .. };
    var pre_err = http::Error { .. };
    let pre_v = run_pre_hop_stages(
        session, ctx, url_val, samesite_eval, safe_method, hop_sec, pre_resp, pre_err, noop,
    );
    let aborted_pre = match pre_v { Abort _ => true, _ => false };
    if aborted_pre {
        return false, if !http::ok(pre_err) {
            pre_err
        } else {
            http::make_error(rfc::STATUS_BAD_REQUEST, "pipeline", "request aborted by client stage")
        };
    }
    let resolved_chain, ok_p = resolve_effective_hop_proxy(
        session, url_val.hostname(), url_val.is_secure_scheme(), proxy_url,
    );
    guard ok_p else {
        return false, http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "invalid proxy configuration");
    }
    // Defense(stream-proxy-hdr-strip): Strips Proxy-Authorization and hop-by-hop headers before proxied stream hops.
    if !resolved_chain.is_direct {
        net::sanitize_tunnel_headers_for_origin(ctx.headers);
    }
    let hop_err = open_single_stream_hop(
        session, ctx, url_val, proxy_url[..], resolved_chain, hop_us, signal, out_stream,
    );
    guard http::ok(hop_err) else { return false, hop_err; }

    var empty_arena = http::OverflowArena { .. };
    ingest_hop_response_cookies(session, ctx, url_val, samesite_eval, out_stream.headers, empty_arena);
    let loc_hdr = http::get_header(out_stream.headers, "Location");
    let is_redir = rfc::is_redirect_status(out_stream.status_code) && loc_hdr.len > 0;
    guard is_redir else { return true, http::Error { .. }; }
    if ctx.redirect_mode == client::RedirectMode.Manual {
        return true, http::Error { .. };
    }
    if ctx.redirect_mode == client::RedirectMode.Error {
        close_redirect_hop_stream(session, out_stream);
        out_stream = client::ResponseStream { .. };
        return false, http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "redirects disabled by mode");
    }

    var tmp_resp = http::Response {
        status_code: out_stream.status_code, headers: copy(out_stream.headers), ..
    };
    let follow, redir_err = process_redirect_hop(session, ctx, tmp_resp, empty_arena, url_val, loc_hdr);
    close_redirect_hop_stream(session, out_stream);
    out_stream = client::ResponseStream { .. };
    guard follow else { return false, redir_err; }
    ctx.redirect_us = goose_core::add_sat_i64(
        ctx.redirect_us, goose_core::sub_sat_i64(client::effective_clock_us(session), hop_us),
    );
    guard ctx.url_chain.len > 0 else {
        return false, http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "redirect chain empty");
    }
    url_val = copy(ctx.url_chain[ctx.url_chain.len - 1]);
    return false, http::Error { .. };
}

fn open_stream_with_pipeline(
    session:    client::Session&,
    req:        const http::Request&,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    out_stream = client::ResponseStream { .. };
    session.last_timings = client::RequestTimings { .. };
    session.last_redirect_us = 0;
    session.last_total_us = 0;
    guard !signal.aborted else { return make_abort_error(signal); }
    let now_us = client::effective_clock_us(session);
    var url_val = url::Url { .. };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let prep0 = prepare_stream_url_and_proxy(
        session, req, div_euclid(now_us, 1000000), url_val, proxy_url, proxy_chain,
    );
    guard http::ok(prep0) else { return prep0; }

    var ctx = init_execution_context(session, req, url_val);
    defer if req.is_secret_body {
        core::secure_zeroize_slice(ctx.body[..]);
    };
    var noop = wire::NoOpStage { .. };
    for _ in 32 {
        guard !signal.aborted else { return make_abort_error(signal); }
        let done, err = step_stream_pipeline_hop(
            session, ctx, url_val, proxy_url, signal, noop, out_stream,
        );
        if !http::ok(err) { return err; }
        if done {
            out_stream.redirect_count = ctx.redirect_count as i32;
            session.last_timings = ctx.timings;
            session.last_redirect_us = ctx.redirect_us;
            return http::Error { .. };
        }
    }
    return http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "maximum redirect hops exceeded");
}

fn prepare_stream_url_and_proxy(
    session:       client::Session&,
    req:           const http::Request&,
    now_sec:       i64,
    out_url:       url::Url&,
    out_proxy_url: u8[..256]&,
    out_proxy:     net::ProxyChain&,
) -> http::Error {
    var parsed, url_err = url::parse(req.url[..]);
    guard url_err == url::ParseError.None && parsed.valid && parsed.is_http_or_https() else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "invalid request URL");
    }
    if session.enable_hsts && parsed.scheme() == "http" && session.hsts.is_hsts_host(parsed.hostname(), now_sec) {
        let v_hsts = stage_client_url_hsts(parsed, session.hsts, true, now_sec);
        var hp = wire::begin_pipeline();
        guard hp.step(v_hsts) else {
            return http::make_error(
                rfc::STATUS_BAD_REQUEST, "hsts", "ERR_HSTS_UPGRADE_FAILED: URL exceeds HSTS upgrade capacity",
            );
        }
    }
    if session.https_only && parsed.scheme() != "https" {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "ssrf_guard", "https_only policy violated");
    }
    let ssrf_err = client::validate_url_against_ssrf(parsed, session.ssrf_guard);
    if ssrf_err != client::RedirectError.None {
        return http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", redirect_error_to_string(ssrf_err));
    }
    let chain, ok_p = resolve_effective_hop_proxy(
        session, parsed.hostname(), parsed.is_secure_scheme(), out_proxy_url,
    );
    guard ok_p else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "invalid proxy configuration");
    }
    out_url = copy(parsed);
    out_proxy = chain;
    return http::Error { .. };
}

fn acquire_stream_pooled_conn_with_ctx(
    session:     client::Session&,
    ctx:         const RequestExecutionContext&,
    url_val:     const url::Url&,
    proxy_url:   const u8[:],
    proxy_chain: const net::ProxyChain&,
    now_sec:     i64,
    now_ms:      i64,
    now_ns:      i64,
    signal:      const client::AbortSignal&,
) -> i32, http::Error {
    guard !signal.aborted else { return -1, make_abort_error(signal); }
    let host_str = url_val.hostname();
    let eff_port = url_val.effective_port();
    guard url_val.is_http_or_https() && eff_port > 0 && eff_port <= 65535 else {
        return -1, http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "unsupported request URL scheme or port");
    }
    let port_num = eff_port as u16;
    let is_https = url_val.is_secure_scheme();
    var dns_candidates: net::DnsCandidate[..32] = [];
    var ech_list:       u8[..512]               = [];
    let needs_dns = proxy_chain.is_direct ||
        (proxy_chain.servers.len > 0 && proxy_chain.servers[0].scheme == net::ProxyScheme.Socks5);
    if needs_dns {
        let dns_err = resolve_and_validate_live_host(session, host_str, port_num, now_sec, dns_candidates, ech_list);
        guard http::ok(dns_err) else { return -1, dns_err; }
    } else if is_https {
        let ech_err = resolve_live_host_ech_only(session, host_str, now_sec, ech_list);
        guard http::ok(ech_err) else { return -1, ech_err; }
    }
    guard !signal.aborted else { return -1, make_abort_error(signal); }

    let pool_key = build_live_hop_pool_key(session, ctx, host_str, port_num, is_https, proxy_chain, now_sec);
    let dial_spec = PooledDialSpec {
        proxy_url:          proxy_url,
        host_str:           host_str,
        ech_list:           ech_list[..],
        port_num:           port_num,
        is_https:           is_https,
        connect_timeout_ms: calc_phase_timeout_ms(session.connect_timeout_ms, session.timeout_ms, 0),
        tls_timeout_ms:     calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, 0),
        now_sec:            now_sec,
        now_ms:             now_ms,
        now_ns:             now_ns,
    };
    let conn_id, has_pooled = acquire_primary_pooled_connection(session, pool_key, dns_candidates[..], now_ns);
    if has_pooled { return conn_id, http::Error { .. }; }
    return establish_pooled_connection(session, pool_key, proxy_chain, dns_candidates[..], dial_spec);
}

fn acquire_stream_pooled_conn(
    session:     client::Session&,
    req:         const http::Request&,
    url_val:     const url::Url&,
    proxy_url:   const u8[:],
    proxy_chain: const net::ProxyChain&,
    now_sec:     i64,
    now_ms:      i64,
    now_ns:      i64,
    signal:      const client::AbortSignal&,
) -> i32, http::Error {
    let ctx = init_execution_context(session, req, url_val);
    return acquire_stream_pooled_conn_with_ctx(
        session, ctx, url_val, proxy_url, proxy_chain, now_sec, now_ms, now_ns, signal,
    );
}

fn read_h1_mmap_response(
    session:  client::Session&,
    conn:     net::PooledConnection&,
    conn_id:  i32,
    ctx:      const RequestExecutionContext&,
    url_val:  const url::Url&,
    out_resp: http::Response&,
    released: bool&,
) -> bool {
    let eff_tmo = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let max_b: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    var hdr_buf: u8[>..] = [];
    if conn.rx_buf.len > 0 {
        hdr_buf.append(conn.rx_buf[..]);
        conn.rx_buf.clear();
    }
    let deadline_ns = wing::calc_body_deadline_ns(eff_tmo);
    var interim_count: i32 = 0;
    loop {
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(deadline_ns, eff_tmo);
        guard ok_t else { return false; }
        let hdr_end, ok_hdr = wing::read_response_headers_into(conn, hdr_buf, rem_ms);
        guard ok_hdr && hdr_end >= 0 && hdr_end <= hdr_buf.len else { return false; }
        http::reset_response(out_resp);
        guard wing::parse_response_headers(hdr_buf[..hdr_end], out_resp) else { return false; }
        let left_start = hdr_end + 4;
        guard left_start >= 0 && left_start <= hdr_buf.len else { return false; }
        let is_interim = out_resp.status_code >= 100 && out_resp.status_code < 200 &&
            out_resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS;
        if is_interim {
            guard !out_resp.had_te_cl_conflict &&
                !http::has_header(out_resp.headers, "Transfer-Encoding") &&
                !http::has_header(out_resp.headers, "Content-Length") else {
                return false;
            }
            interim_count += 1;
            guard interim_count <= 5 else { return false; }
            hdr_buf.compact_wire_buffer(left_start);
            continue;
        }
        let leftover = hdr_buf[left_start..hdr_buf.len];
        var hop_req = http::Request { .. };
        let _ = hop_req.method.try_set(ctx.current_method[..]);
        http::copy_headers(ctx.headers, hop_req.headers);
        let ok_b, keep_alive = wing::pump_response_body(conn, hop_req, out_resp, leftover, eff_tmo, max_b);
        guard ok_b else { return false; }
        out_resp.effective_url = copy(url_val.href);
        http::copy_headers(ctx.headers, out_resp.sent_headers);
        if keep_alive && !session.http1_0 && conn.rx_buf.len == 0 && !conn.source_exhausted {
            let clk_us = client::effective_clock_us(session);
            let rel_ns = if clk_us >= goose_core::I64_MAX / 1000 {
                goose_core::I64_MAX
            } else if clk_us <= 0 {
                0
            } else {
                clk_us * 1000
            };
            session.pool.release_connection(conn_id, rel_ns);
            released = true;
        }
        return true;
    }
    return false;
}

fn send_h1_mmap_upload(
    session:  client::Session&,
    conn_id:  i32,
    ctx:      const RequestExecutionContext&,
    url_val:  const url::Url&,
    mf:       const core::MmapFile&,
    out_resp: http::Response&,
) -> bool {
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    record_session_transport_meta(session, conn);

    guard !http::has_header(ctx.headers, "Transfer-Encoding") else { return false; }
    if http::has_header(ctx.headers, "Content-Length") {
        let parsed_cl, ok_cl = http::validate_content_length_value(http::get_header(ctx.headers, "Content-Length"));
        guard ok_cl && parsed_cl >= 0 && (parsed_cl as u64) == mf.size else { return false; }
    }
    var req_target: u8[..2048] = [];
    guard format_h2_request_target_path(url_val, req_target) else { return false; }
    var host_buf: u8[..300] = [];
    url::format_outgoing_host(url_val, host_buf);
    var head_wire: u8[..65536] = [];
    let ver: const u8[:] = if session.http1_0 { "HTTP/1.0" } else { "HTTP/1.1" };
    guard wire::encode_h1_request(
        ctx.current_method[..], req_target[..], host_buf[..], ctx.headers, "",
        wire::H1HeaderFilterMode.PreserveAll, head_wire, ver,
    ) else {
        return false;
    }
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, head_wire[..], wr_dl) else { return false; }

    var chunk_buf: u8[32768] = [0; 32768];
    var off = 0 as u64;
    while off < mf.size {
        let want = min(mf.size - off, 32768) as i64;
        guard want > 0 && want <= chunk_buf.len else { return false; }
        let got, ok_r = core::mmap_file_read(mf, off, chunk_buf[..want]);
        guard ok_r && got > 0 && got <= want else { return false; }
        guard send_all_deadline(conn.transport, chunk_buf[..got], wr_dl) else { return false; }
        off += got as! u64;
    }
    return read_h1_mmap_response(session, conn, conn_id, ctx, url_val, out_resp, released);
}

fn send_h2_mmap_upload_chunks(
    session:    client::Session&,
    conn:       net::PooledConnection&,
    hpack_idx:  i32,
    stream_id:  u32,
    eff_tmo:    u32,
    wr_dl:      i64,
    mf:         const core::MmapFile&,
    out_stream: client::ResponseStream&,
) -> bool {
    var stream_win: i64 = goose_core::add_sat_i64(
        conn.h2_peer_initial_window_size, mux_take_stream_window(hpack_idx, stream_id),
    );
    var sig = client::AbortSignal { .. };
    var chunk_buf:  u8[32768]   = [0; 32768];
    var data_frame: u8[..65536] = [];
    var off = 0 as u64;
    while off < mf.size {
        if conn.h2_peer_conn_send_window <= 0 || stream_win <= 0 {
            let w_err = pump_h2_stream_send_window_abortable(
                conn, hpack_idx, eff_tmo, sig, out_stream, stream_win, wr_dl,
            );
            guard http::ok(w_err) else { return false; }
        }
        guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else { return false; }
        let max_f = g_h2_mux_peer_max_frame[hpack_idx] as i64;
        let max_cap = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 32768);
        let avail_win = min(conn.h2_peer_conn_send_window, stream_win);
        let rem = mf.size - off;
        let want = min(rem, min(avail_win, max_cap) as! u64) as i64;
        guard want > 0 && want <= 32768 else { return false; }
        let got, ok_r = core::mmap_file_read(mf, off, chunk_buf[..want]);
        guard ok_r && got > 0 && got <= want else { return false; }
        let is_fin = (off + (got as! u64)) >= mf.size;
        data_frame.clear();
        guard wire::encode_data_frame(stream_id, chunk_buf[..got], is_fin, data_frame) &&
            send_all_deadline(conn.transport, data_frame[..], wr_dl) else {
            return false;
        }
        conn.h2_peer_conn_send_window = if got < conn.h2_peer_conn_send_window {
            conn.h2_peer_conn_send_window - got
        } else {
            0
        };
        stream_win = if got < stream_win { stream_win - got } else { 0 };
        off += got as! u64;
    }
    return true;
}

fn send_h2_mmap_upload(
    session:  client::Session&,
    conn_id:  i32,
    ctx:      const RequestExecutionContext&,
    url_val:  const url::Url&,
    mf:       const core::MmapFile&,
    out_resp: http::Response&,
) -> bool {
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    record_session_transport_meta(session, conn);

    let stream_id = conn.next_h2_stream_id;
    guard stream_id > 0 && stream_id <= rfc::H2_MAX_STREAM_ID && (stream_id & 1) == 1 else {
        conn.no_new_exchanges = true;
        return false;
    }
    let hpack_idx, is_new = net::acquire_hpack_slot_id(conn);
    guard ensure_h2_mux_slot(hpack_idx) else { return false; }
    if is_new {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    var hdr_wire: u8[..65536] = [];
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else { return false; }
    let peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
    guard encode_h2_headers_block(
        ctx.current_method[..], url_val, url_val.is_secure_scheme(), ctx.headers, hpack_enc,
        stream_id, mf.size == 0, !conn.h2_preface_sent, hdr_wire,
        peer_mf, shaping.h2,
    ) else {
        return false;
    }
    let eff_tmo = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, hdr_wire[..], wr_dl) else { return false; }
    mark_client_h2_preface_sent(conn, hpack_idx, shaping.h2);

    http::reset_response(out_resp);
    let _ = out_resp.protocol.try_set("HTTP/2");
    let max_b: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    var state = H2RecvState {
        hpack_idx:      hpack_idx,
        max_body_bytes: wing::resolve_max_body_bytes(max_b),
        ..
    };
    var tmp_stream = client::ResponseStream { h2_stream_id: stream_id, read_timeout_ms: eff_tmo, .. };
    guard send_h2_mmap_upload_chunks(session, conn, hpack_idx, stream_id, eff_tmo, wr_dl, mf, tmp_stream) else {
        return false;
    }
    let next_sid = goose_core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    var out_arena = http::OverflowArena { .. };
    var rx_accum: u8[>..] = [];
    if tmp_stream.rx_buf.len > 0 { rx_accum.append(tmp_stream.rx_buf[..]); }
    let is_head = ctx.current_method[..] == "HEAD";
    guard recv_h2_response_loop_with_state(
        conn, stream_id, is_head, eff_tmo, out_resp, out_arena, state, rx_accum,
    ) else {
        return false;
    }
    out_resp.effective_url = copy(url_val.href);
    http::copy_headers(ctx.headers, out_resp.sent_headers);
    if !conn.no_new_exchanges {
        session.pool.release_connection(conn_id, goose_core::mul_sat_i64(client::effective_clock_us(session), 1000));
        released = true;
    }
    return true;
}

fn wait_h3_mmap_response(
    session:     client::Session&,
    slot:        H3PooledEndpointSlot&,
    q_sid:       u64,
    ctx:         const RequestExecutionContext&,
    url_val:     const url::Url&,
    deadline_ns: i64,
    out_resp:    http::Response&,
) -> bool {
    let max_body = if session.max_response_body_bytes > 0 { session.max_response_body_bytes } else { 16777216 };
    let is_head = ctx.current_method[..] == "HEAD";
    var out_body: u8[>..] = [];
    loop {
        let _ = http3::drain_response_body(slot.h3_conn, q_sid, out_body);
        guard out_body.len <= max_body else { return false; }
        let done, ok_lim = h3_ep_is_stream_complete(slot.h3_conn, q_sid, is_head, max_body);
        guard ok_lim else { return false; }
        if done { break; }
        guard core::sim_now_ns() < deadline_ns && h3_ep_step_io(slot, deadline_ns, q_sid, true) else {
            return false;
        }
    }
    let sc, ok_sc = http3::get_status_code(slot.h3_conn, q_sid);
    guard ok_sc else { return false; }
    let _ = http3::drain_response_body(slot.h3_conn, q_sid, out_body);
    guard out_body.len <= max_body else { return false; }
    let _ = session.last_remote_ip.try_set(slot.peer_ip[..]);
    session.last_tls_used = true;
    let _ = session.last_tls_alpn.try_set("h3");
    populate_h3_response_from_stream(slot.h3_conn, q_sid, sc, url_val, ctx.headers, out_resp);
    out_resp.body.clear();
    out_resp.body.append(out_body[..]);
    return true;
}

fn send_h3_mmap_upload(
    session:  client::Session&,
    slot_idx: i64,
    ctx:      const RequestExecutionContext&,
    url_val:  const url::Url&,
    mf:       const core::MmapFile&,
    out_resp: http::Response&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_ep_pool.len &&
        g_h3_ep_pool[slot_idx].molt.phase == core::MoltPhase.Live else { return false; }
    let slot .= g_h3_ep_pool[slot_idx].value;
    let q_sid, ok_qs = quic::quic_endpoint_open_bidi_stream(slot.qep, slot.conn_id);
    let h_sid, ok_hs = http3::open_request_stream(slot.h3_conn);
    guard ok_qs && ok_hs && q_sid == h_sid else { return false; }

    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(url_val, path_buf) else { return false; }
    var auth_buf: u8[..300] = [];
    url::format_outgoing_host(url_val, auth_buf);
    var hop_hdrs = http::HeaderMap { .. };
    http::copy_headers(ctx.headers, hop_hdrs);
    http::remove_header_by_name(hop_hdrs, "transfer-encoding");
    let eff_tmo = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let deadline_ns = wing::calc_body_deadline_ns(eff_tmo);
    var hdr_wire: u8[>..] = [];
    guard http3::send_request_headers(
        slot.h3_conn, q_sid, ctx.current_method[..], url_val.scheme(), auth_buf[..],
        path_buf[..], hop_hdrs, mf.size == 0, hdr_wire,
    ) && h3_ep_stream_write_all(slot, q_sid, hdr_wire[..], mf.size == 0, deadline_ns) else {
        return false;
    }
    var chunk_buf: u8[16384] = [0; 16384];
    var data_wire: u8[>..]   = [];
    var off = 0 as u64;
    while off < mf.size {
        let want = min(mf.size - off, 16384) as i64;
        guard want > 0 && want <= chunk_buf.len else { return false; }
        let got, ok_r = core::mmap_file_read(mf, off, chunk_buf[..want]);
        guard ok_r && got > 0 && got <= want else { return false; }
        let is_last = (off + (got as! u64)) >= mf.size;
        data_wire.clear();
        guard http3::send_request_data(slot.h3_conn, q_sid, chunk_buf[..got], is_last, data_wire) &&
            h3_ep_stream_write_all(slot, q_sid, data_wire[..], is_last, deadline_ns) else {
            return false;
        }
        off += got as! u64;
    }
    return wait_h3_mmap_response(session, slot, q_sid, ctx, url_val, deadline_ns, out_resp);
}

fn execute_file_upload_internal(
    session:   client::Session&,
    req:       const http::Request&,
    file_path: const u8[:],
) -> http::Response, http::Error {
    let mf, ok_mf = core::mmap_file_open(file_path);
    guard ok_mf else {
        return http::Response { .. }, http::make_error(rfc::STATUS_BAD_REQUEST, "file", "failed to open upload file");
    }
    defer core::mmap_file_close(mf);

    let now_us = client::effective_clock_us(session);
    var url_val = url::Url { .. };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let prep_err = prepare_stream_url_and_proxy(
        session, req, div_euclid(now_us, 1000000), url_val, proxy_url, proxy_chain,
    );
    guard http::ok(prep_err) else { return http::Response { .. }, prep_err; }

    var ctx = init_execution_context(session, req, url_val);
    defer if req.is_secret_body {
        core::secure_zeroize_slice(ctx.body[..]);
    };
    var samesite_eval = cookie::SameSiteCookieContext { .. };
    var pre_resp = http::Response { .. };
    var pre_err = http::Error { .. };
    var noop = wire::NoOpStage { .. };
    let pre_v = run_pre_hop_stages(
        session, ctx, url_val, samesite_eval, false, div_euclid(now_us, 1000000), pre_resp, pre_err, noop,
    );
    let aborted_pre = match pre_v { Abort _ => true, _ => false };
    if aborted_pre {
        return pre_resp, if !http::ok(pre_err) {
            pre_err
        } else {
            http::make_error(rfc::STATUS_BAD_REQUEST, "pipeline", "upload aborted by client stage")
        };
    }
    if http::has_header(ctx.headers, "Transfer-Encoding") {
        return http::Response { .. }, http::make_error(
            rfc::STATUS_BAD_REQUEST, "upload", "Transfer-Encoding is not supported for mmap file upload",
        );
    }
    if http::has_header(ctx.headers, "Content-Length") {
        let parsed_cl, ok_cl = http::validate_content_length_value(http::get_header(ctx.headers, "Content-Length"));
        guard ok_cl && parsed_cl >= 0 && (parsed_cl as u64) == mf.size else {
            return http::Response { .. }, http::make_error(
                rfc::STATUS_BAD_REQUEST, "upload", "Content-Length does not match uploaded file size",
            );
        }
    } else {
        var cl_buf: u8[..32] = [];
        mf.size.format_u64_dec(cl_buf);
        guard http::insert_header(ctx.headers, "Content-Length", cl_buf[..]) else {
            return http::Response { .. }, http::make_error(
                rfc::STATUS_BAD_REQUEST, "upload", "Content-Length header exceeds capacity",
            );
        }
    }
    let resolved_chain, ok_p = resolve_effective_hop_proxy(
        session, url_val.hostname(), url_val.is_secure_scheme(), proxy_url,
    );
    guard ok_p else {
        return http::Response { .. }, http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "invalid proxy configuration");
    }
    proxy_chain = resolved_chain;
    if !resolved_chain.is_direct {
        net::sanitize_tunnel_headers_for_origin(ctx.headers);
    }

    var resp = http::Response { .. };
    var empty_sig = client::AbortSignal { .. };
    let h3_slot, used_h3, h3_err = try_acquire_stream_h3_slot(
        session, ctx, url_val, proxy_chain, div_euclid(now_us, 1000000), empty_sig,
    );
    if used_h3 {
        guard http::ok(h3_err) else { return resp, h3_err; }
        guard send_h3_mmap_upload(session, h3_slot, ctx, url_val, mf, resp) else {
            h3_ep_close_slot(h3_slot);
            return resp, http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 file upload failed");
        }
        var empty_arena = http::OverflowArena { .. };
        ingest_hop_response_cookies(session, ctx, url_val, samesite_eval, resp.headers, empty_arena);
        return resp, http::Error { .. };
    }

    let conn_id, dial_err = acquire_stream_pooled_conn_with_ctx(
        session, ctx, url_val, proxy_url[..], proxy_chain,
        div_euclid(now_us, 1000000), div_euclid(now_us, 1000), goose_core::mul_sat_i64(now_us, 1000), empty_sig,
    );
    guard http::ok(dial_err) else { return resp, dial_err; }
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        return resp, http::make_error(rfc::STATUS_BAD_GATEWAY, "upload", "connection lost after dial");
    }
    let ok_up = if session.pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2 {
        send_h2_mmap_upload(session, conn_id, ctx, url_val, mf, resp)
    } else {
        send_h1_mmap_upload(session, conn_id, ctx, url_val, mf, resp)
    };
    guard ok_up else {
        return resp, http::make_error(rfc::STATUS_BAD_GATEWAY, "upload", "streaming file upload failed");
    }
    var empty_arena = http::OverflowArena { .. };
    ingest_hop_response_cookies(session, ctx, url_val, samesite_eval, resp.headers, empty_arena);
    return resp, http::Error { .. };
}
