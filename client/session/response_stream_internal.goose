// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal live HTTP/1.1 and HTTP/2 incremental response streaming and AbortSignal helpers.
namespace wing_client_internal;

import std;
import core;
import rfc.http;
import rfc.h2;
import http.request;
import http.response;
import http.headers;
import http.hsts;
import security.ssrf;
import net.pool;
import net.proxy;
import net.transport;
import http2.framing;
import http2.hpack;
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
import .hop_dispatch_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace wire = wing_wire;

const STREAM_ABORT_POLL_SLICE_MS: u32 = 50;

const H2_STREAM_WU_THRESHOLD: u32 = 32768;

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
    for _ in 4096 {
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
    return -2, false;
}

fn send_h2_rst_cancel(conn: net::PooledConnection&, stream_id: u32) {
    guard stream_id > 0 else { return; }
    var frame: u8[..32] = [];
    if wire::encode_rst_stream_frame(stream_id, rfc::H2_ERR_CANCEL, frame) {
        let _ = wing::send_all(conn.transport, frame[..]);
    }
}

fn stream_drain_decoded_buf(stream: client::ResponseStream&, dst: u8[:]) -> i64 {
    let pos = stream.decoded_pos;
    guard pos >= 0 && pos < stream.decoded_buf.len && dst.len > 0 else { return 0; }
    let avail = stream.decoded_buf.len - pos;
    let take = min(avail, dst.len);
    let end_pos = pos + take;
    guard end_pos >= pos && end_pos <= stream.decoded_buf.len else { return 0; }
    core::copy_bytes_fast(dst, 0, stream.decoded_buf[pos..end_pos]);
    stream.decoded_pos = end_pos;
    if stream.decoded_pos >= stream.decoded_buf.len {
        stream.decoded_buf.clear();
        stream.decoded_pos = 0;
    }
    return take;
}

fn stream_record_body_bytes(stream: client::ResponseStream&, added: i64) -> bool {
    guard added >= 0 else { return false; }
    let next_total = core::add_sat_u64(stream.bytes_read, added as! u64);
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
    var tok = core::make_byte_tokenizer(trimmed, ',');
    loop {
        let piece, ok_t = core::token_next(tok);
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

fn classify_h1_stream_framing(
    method:     const u8[:],
    resp:       const http::Response&,
    out_stream: client::ResponseStream&,
) -> bool {
    let conn_hdr = http::find_header(resp.headers, "Connection");
    let is_http10 = resp.protocol[..] == "HTTP/1.0";
    out_stream.keep_alive = if is_http10 {
        conn_hdr.contains_fold("keep-alive")
    } else {
        !conn_hdr.contains_fold("close")
    };
    if resp.had_te_cl_conflict {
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
    let crlf = core::find_crlf(head_bytes);
    guard crlf > 0 && crlf <= head_bytes.len else { return false, false; }
    var tmp_resp = http::Response { .. };
    guard wing::parse_h1_status_line(head_bytes[..crlf], tmp_resp) else { return false, false; }
    let hdr_start = core::add_sat_i64(crlf, 2);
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
    var scratch: u8[4096] = [0; 4096];
    for _ in 512 {
        let sep = core::fast_find_crlfcrlf(out_stream.rx_buf[..]);
        if sep >= 0 && sep <= out_stream.rx_buf.len {
            let body_off = sep + 4;
            let is_interim, ok_head = parse_h1_head_block_into_stream(
                out_stream.rx_buf[..sep], method, out_stream,
            );
            guard ok_head else {
                return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "malformed HTTP/1.1 response head");
            }
            out_stream.rx_buf.compact_wire_buffer(body_off);
            if is_interim { continue; }
            return http::Error { .. };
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
    return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "response headers too large");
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
    url_val:        const core::Url&,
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
        guard client::encode_chunked_payload(req.body[..], req.trailers, 4096, chunk_wire) else {
            return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "failed to encode HTTP/1.1 chunked body");
        }
    }
    return http::Error { .. };
}

fn open_h1_response_stream(
    conn:       net::PooledConnection&,
    req:        const http::Request&,
    url_val:    const core::Url&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    var head_wire:  u8[..4096] = [];
    var chunk_wire: u8[>..]    = [];
    defer if req.is_secret_body { core::secure_zeroize_slice(chunk_wire[..]); };
    var use_chunk_wire = false;
    let prep_err = prepare_h1_stream_wire(req, url_val, head_wire, chunk_wire, use_chunk_wire);
    guard http::ok(prep_err) else { return prep_err; }
    guard !signal.aborted else { return make_abort_error(signal); }
    guard wing::send_all(conn.transport, head_wire[..]) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/1.1 request head");
    }
    let body_wire = if use_chunk_wire { chunk_wire[..] } else { req.body[..] };
    if body_wire.len > 0 {
        guard !signal.aborted else { return make_abort_error(signal); }
        guard wing::send_all(conn.transport, body_wire) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/1.1 request body");
        }
    }
    out_stream.proto = client::ResponseStreamProto.Http1;
    return read_h1_response_head_abortable(conn, req.method[..], timeout_ms, signal, out_stream);
}

fn flush_h2_stream_window_updates(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
) -> bool {
    var wu: u8[..32] = [];
    if stream.h2_pending_conn_wu >= H2_STREAM_WU_THRESHOLD {
        guard wire::encode_window_update_frame(0, stream.h2_pending_conn_wu, wu) else { return false; }
        stream.h2_pending_conn_wu = 0;
    }
    if !stream.completed && stream.h2_pending_strm_wu >= H2_STREAM_WU_THRESHOLD {
        guard wire::encode_window_update_frame(stream.h2_stream_id, stream.h2_pending_strm_wu, wu) else {
            return false;
        }
        stream.h2_pending_strm_wu = 0;
    }
    guard wu.len > 0 else { return true; }
    return wing::send_all(conn.transport, wu[..]);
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
        guard core::add_sat_i64(start, pad_len) <= end else { return "", false; }
        end = core::sub_sat_i64(end, pad_len);
    }
    if (flags & rfc::H2_FLAG_PRIORITY) != 0 {
        guard core::add_sat_i64(start, 5) <= end else { return "", false; }
        start = core::add_sat_i64(start, 5);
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
        let inc = core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        return inc > 0;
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

fn try_pop_buffered_h2_frame(
    rx_buf:  u8[..65536]&,
    out_hdr: http2::FrameHeader&,
    out_pay: u8[..16384]&,
) -> bool, bool {
    guard rx_buf.len >= rfc::H2_FRAME_HEADER_LEN else { return false, true; }
    let hdr, h_err = http2::parse_frame_header(rx_buf[..], 16384);
    guard h_err == rfc::H2_ERR_NO_ERROR else { return false, false; }
    let total = rfc::H2_FRAME_HEADER_LEN + hdr.length;
    guard total >= rfc::H2_FRAME_HEADER_LEN && rx_buf.len >= total else { return false, true; }
    guard out_pay.try_set(rx_buf[rfc::H2_FRAME_HEADER_LEN..total]) else { return false, false; }
    rx_buf.compact_wire_buffer(total);
    out_hdr = hdr;
    return true, true;
}

fn read_h2_frame_abortable(
    conn:       net::PooledConnection&,
    stream:     client::ResponseStream&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_hdr:    http2::FrameHeader&,
    out_pay:    u8[..16384]&,
) -> bool, bool {
    out_pay.clear();
    let deadline_ns = wing::calc_body_deadline_ns(timeout_ms);
    var scratch: u8[4096] = [0; 4096];
    for _ in 1024 {
        let ready, ok_buf = try_pop_buffered_h2_frame(stream.rx_buf, out_hdr, out_pay);
        guard ok_buf else { return false, false; }
        if ready { return true, false; }
        guard !signal.aborted else { return false, true; }
        let rem_ms, ok_t = wing::next_body_step_timeout_ms(deadline_ns, timeout_ms);
        guard ok_t else { return false, false; }
        let n, aborted = stream_recv_abortable(conn.transport, scratch[..], rem_ms, signal);
        guard !aborted else { return false, true; }
        guard n > 0 && n <= scratch.len && stream.rx_buf.try_append(scratch[..n]) else { return false, false; }
    }
    return false, false;
}

fn read_h2_header_block_abortable(
    conn:       net::PooledConnection&,
    stream:     client::ResponseStream&,
    first_hdr:  const http2::FrameHeader&,
    first_pay:  const u8[:],
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_frag:   u8[..32768]&,
) -> bool, bool {
    out_frag.clear();
    let head_part, ok_strip = strip_h2_headers_fragment(first_hdr.flags, first_pay);
    guard ok_strip && out_frag.try_append(head_part) else { return false, false; }
    if (first_hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return true, false;
    }
    var cont_hdr = http2::FrameHeader { .. };
    var cont_pay: u8[..16384] = [];
    for _ in 64 {
        let ok_f, aborted = read_h2_frame_abortable(conn, stream, timeout_ms, signal, cont_hdr, cont_pay);
        guard !aborted else { return false, true; }
        guard ok_f && cont_hdr.frame_type == rfc::H2_FRAME_CONTINUATION &&
            cont_hdr.stream_id == first_hdr.stream_id &&
            out_frag.try_append(cont_pay[..]) else {
            return false, false;
        }
        if (cont_hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
            return true, false;
        }
    }
    return false, false;
}

fn process_h2_initial_headers_frame(
    conn:       net::PooledConnection&,
    hdr:        const http2::FrameHeader&,
    pay:        const u8[:],
    hpack_dec:  http2::DynamicTable&,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> bool, http::Error {
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 stream reset by peer");
    }
    guard hdr.frame_type == rfc::H2_FRAME_HEADERS else {
        return false, http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "unexpected HTTP/2 frame before headers");
    }
    var frag: u8[..32768] = [];
    let ok_blk, ab_blk = read_h2_header_block_abortable(
        conn, out_stream, hdr, pay, timeout_ms, signal, frag,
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

fn wait_h2_response_headers_abortable(
    conn:       net::PooledConnection&,
    hpack_idx:  i32,
    timeout_ms: u32,
    signal:     const client::AbortSignal&,
    out_stream: client::ResponseStream&,
) -> http::Error {
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..16384] = [];
    for _ in 256 {
        let ok_f, aborted = read_h2_frame_abortable(conn, out_stream, timeout_ms, signal, hdr, pay);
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
        if hdr.stream_id != out_stream.h2_stream_id { continue; }
        let is_interim, hdr_err = process_h2_initial_headers_frame(
            conn, hdr, pay[..], hpack_dec, timeout_ms, signal, out_stream,
        );
        guard http::ok(hdr_err) else { return hdr_err; }
        if !is_interim { return http::Error { .. }; }
    }
    return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "too many HTTP/2 frames before headers");
}

fn open_h2_response_stream(
    conn:       net::PooledConnection&,
    req:        const http::Request&,
    url_val:    const core::Url&,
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
    guard hpack_idx >= 0 else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HPACK slot exhausted");
    }
    if is_new { http2::reset_hpack_slot(hpack_idx); }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);

    var ctx = RequestExecutionContext { .. };
    let _ = ctx.current_method.try_set(req.method[..]);
    http::copy_headers(req.headers, ctx.headers);
    ctx.body.append(req.body[..]);

    let max_send_win = min(conn.h2_peer_initial_window_size as i64, conn.h2_peer_conn_send_window);
    var wire_out: u8[..65536] = [];
    guard encode_h2_request(
        req.method[..], url_val, is_https, ctx, hpack_enc, stream_id, !conn.h2_preface_sent, wire_out, max_send_win,
    ) else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "stream", "failed to encode HTTP/2 request");
    }
    guard !signal.aborted else { return make_abort_error(signal); }
    guard wing::send_all(conn.transport, wire_out[..]) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "failed to send HTTP/2 request");
    }
    conn.h2_peer_conn_send_window = core::sub_sat_i64(conn.h2_peer_conn_send_window, req.body.len);
    conn.h2_preface_sent = true;
    let next_sid = core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    if conn.rx_buf.len > 0 {
        guard out_stream.rx_buf.try_append(conn.rx_buf[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "stream", "HTTP/2 rx buffer overflow");
        }
        conn.rx_buf.clear();
    }
    out_stream.proto = client::ResponseStreamProto.Http2;
    out_stream.framing = client::ResponseBodyFraming.Http2Stream;
    out_stream.h2_stream_id = stream_id;
    out_stream.h2_is_head = req.method[..].eq_ascii_fold(rfc::METHOD_HEAD);
    out_stream.keep_alive = true;
    let _ = out_stream.protocol.try_set("HTTP/2");
    return wait_h2_response_headers_abortable(conn, hpack_idx, timeout_ms, signal, out_stream);
}

fn read_h1_fixed_chunk(
    conn:   net::PooledConnection&,
    stream: client::ResponseStream&,
    dst:    u8[:],
    signal: const client::AbortSignal&,
) -> i64, client::ResponseStreamReadStatus {
    let cl_u64 = max(0, stream.content_length) as u64;
    let rem_u64 = core::sub_sat_u64(cl_u64, stream.bytes_read);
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
    let emitted = core::sub_sat_i64(stream.decoded_buf.len, before);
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
    for _ in 512 {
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
    return 0, client::ResponseStreamReadStatus.Error;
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
        guard stream.decoded_buf.try_append(data) else { return false; }
    }
    if hdr.length > 0 {
        stream.h2_pending_conn_wu = core::add_sat_u32(stream.h2_pending_conn_wu, hdr.length);
        stream.h2_pending_strm_wu = core::add_sat_u32(stream.h2_pending_strm_wu, hdr.length);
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
        var pseudo = http2::PseudoHeaders { .. };
        let derr = wire::decode_hpack_to_map(hpack_dec, frag[..], pseudo, stream.trailers, 65535, true);
        let is_end = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        guard ok_blk && derr == rfc::H2_ERR_NO_ERROR && is_end &&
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
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..16384] = [];
    for _ in 512 {
        let ok_f, aborted = read_h2_frame_abortable(conn, stream, stream.read_timeout_ms, signal, hdr, pay);
        guard !aborted else { return 0, client::ResponseStreamReadStatus.Aborted; }
        guard ok_f else { return 0, client::ResponseStreamReadStatus.Error; }
        if hdr.stream_id == 0 {
            guard handle_h2_stream_control_frame(hdr, pay[..], conn, hpack_enc, stream) else {
                return 0, client::ResponseStreamReadStatus.Error;
            }
            continue;
        }
        if hdr.stream_id != stream.h2_stream_id { continue; }
        let n, st, done = handle_h2_body_stream_frame(conn, hdr, pay[..], hpack_dec, stream, dst, signal);
        if done { return n, st; }
    }
    return 0, client::ResponseStreamReadStatus.Error;
}

fn prepare_stream_url_and_proxy(
    session:       client::Session&,
    req:           const http::Request&,
    now_sec:       i64,
    out_url:       core::Url&,
    out_proxy_url: u8[..256]&,
    out_proxy:     net::ProxyChain&,
) -> http::Error {
    var parsed, url_err = core::parse_url(req.url[..]);
    guard url_err == core::UrlParseError.None && parsed.valid && parsed.is_http_or_https() else {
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

fn acquire_stream_pooled_conn(
    session:     client::Session&,
    req:         const http::Request&,
    url_val:     const core::Url&,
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
    }
    guard !signal.aborted else { return -1, make_abort_error(signal); }

    let ctx = init_execution_context(session, req, url_val);
    let pool_key = build_live_hop_pool_key(session, ctx, host_str, port_num, is_https, proxy_chain);
    let first_ip = if dns_candidates.len > 0 { dns_candidates[0].ip[..] } else { "" };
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
    let conn_id, has_pooled = session.pool.acquire_pooled_connection(pool_key, first_ip, now_ns);
    if has_pooled { return conn_id, http::Error { .. }; }
    return establish_pooled_connection(session, pool_key, proxy_chain, dns_candidates[..], dial_spec);
}
