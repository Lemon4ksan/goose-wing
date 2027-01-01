// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal protocol-specific streaming emitters, H1 chunked wire writers,
// cork error classification, and request flow-control window helpers.
// ============================================================================
// Internal Protocol Streaming Emitters (server/stream_internal.goose)
// ----------------------------------------------------------------------------
//   stream_begin_http{1,2,3} | stream_write_http{1,2,3} | stream_end_http1
//     -> stream_emit_h2_frame | stream_flush_pending_ctrl | replenish_single_window
//
// Usage:
//   let st = server_internal::stream_flush_pending_ctrl(stream);
//   let rc = server_internal::cork_flush_error_code(flushed, false);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import rfc.h2;
import rfc.h3_quic;
import http.headers;
import http.response;
import http2.framing;
import http2.hpack;
import quic.packet;
import quic.stream;
import quic.flow_control;
import http3.framing;
import http3.qpack;
import .h1_codec;
import .h1_serialize_internal;
import .cork;
import .stream;
import .stream_consumer;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server = wing_server;

inline fn cork_flush_error_code(flushed: i32, is_empty: bool) -> i32 {
    if flushed == server::CORK_WOULD_BLOCK || (flushed >= 0 && !is_empty) {
        return server::CORK_WOULD_BLOCK;
    }
    return -1;
}

// ---- Shared Wire Egress & Flush Primitives ---------------------------------

inline fn stream_is_hop_by_hop_header(name: const u8[:]) -> bool {
    return rfc::is_connection_specific_header(name) || name.eq_ascii_fold("te");
}

fn stream_flush_pending_ctrl(stream: server::ResponseStream&) -> server::StreamWriteStatus {
    let pos = stream.h1_pending_ctrl_pos;
    guard pos >= 0 && pos < stream.h1_pending_ctrl.len else { return server::StreamWriteStatus.Ok; }
    let tail = stream.h1_pending_ctrl[pos..];
    if stream.cork.sock_fd <= 0 {
        guard tail.len <= stream.cork.buffer.cork_available() else { return server::StreamWriteStatus.WouldBlock; }
        let _ = stream.cork.buffer.cork_write(tail);
        stream.h1_pending_ctrl.clear();
        stream.h1_pending_ctrl_pos = 0;
        return server::StreamWriteStatus.Ok;
    }
    let sent = server::cork_send_raw(stream.cork.sock_fd, tail);
    if sent == server::CORK_WOULD_BLOCK || sent == 0 { return server::StreamWriteStatus.WouldBlock; }
    if sent < 0 {
        stream.closed = true;
        return server::StreamWriteStatus.Error;
    }
    stream.h1_pending_ctrl_pos = goose_core::add_sat_i64(stream.h1_pending_ctrl_pos, sent);
    if stream.h1_pending_ctrl_pos >= stream.h1_pending_ctrl.len {
        stream.h1_pending_ctrl.clear();
        stream.h1_pending_ctrl_pos = 0;
        return server::StreamWriteStatus.Ok;
    }
    return server::StreamWriteStatus.WouldBlock;
}

// Writes an atomic wire block (header + optional payload) to cork or socket.
fn stream_emit_wire_parts(
    stream:  server::ResponseStream&,
    head:    const u8[:],
    payload: const u8[:],
) -> server::StreamWriteStatus {
    let total = goose_core::add_sat_i64(head.len, payload.len);
    guard total > 0 else { return server::StreamWriteStatus.Ok; }
    if stream.cork.sock_fd <= 0 {
        guard total <= stream.cork.buffer.cork_available() else { return server::StreamWriteStatus.WouldBlock; }
        if head.len > 0 { let _ = stream.cork.buffer.cork_write(head); }
        if payload.len > 0 { let _ = stream.cork.buffer.cork_write(payload); }
        return server::StreamWriteStatus.Ok;
    }
    let w = server::server_cork_write2(stream.cork, head, payload);
    if w == server::CORK_WOULD_BLOCK { return server::StreamWriteStatus.WouldBlock; }
    if w < 0 || w < total {
        stream.closed = true;
        return server::StreamWriteStatus.Error;
    }
    return server::StreamWriteStatus.Ok;
}

// ---- Protocol-Specific Header Emitters (stream_begin) ----------------------

inline fn stream_begin_http1_fixed(
    stream:  server::ResponseStream&,
    res:     const http::Response&,
    hdr_buf: u8[..8192]&,
) -> server::StreamWriteStatus {
    var cl_buf: u8[..128] = [];
    guard res.headers.get_combined(rfc::HEADER_CONTENT_LENGTH, cl_buf, 128) else {
        return server::StreamWriteStatus.Error;
    }
    let cl_val, ok_cl = cl_buf[..].trim_lws().parse_i64_dec();
    guard ok_cl && cl_val >= 0 else { return server::StreamWriteStatus.Error; }
    stream.h1_chunked = false;
    stream.h1_content_length = cl_val;
    guard try_serialize_http1_headers(res, stream.server_name[..], hdr_buf, 0, cl_val) else {
        return server::StreamWriteStatus.Error;
    }
    return server::StreamWriteStatus.Ok;
}

inline fn stream_begin_http1_chunked(
    stream:  server::ResponseStream&,
    res:     http::Response&,
    has_te:  bool,
    hdr_buf: u8[..8192]&,
) -> server::StreamWriteStatus {
    // RFC 9112 Section 6.1: Transfer-Encoding - forbidden in HTTP/1.0 responses.
    guard res.protocol[..] != "HTTP/1.0" else { return server::StreamWriteStatus.Error; }
    if has_te {
        var te_buf: u8[..256] = [];
        guard res.headers.get_combined(rfc::HEADER_TRANSFER_ENCODING, te_buf, 256)
            && te_buf[..].trim_lws().eq_ascii_fold("chunked") else {
            return server::StreamWriteStatus.Error;
        }
    }
    http::set_header(res, rfc::HEADER_TRANSFER_ENCODING, "chunked");
    let _ = http::remove_header(res, rfc::HEADER_CONTENT_LENGTH);
    stream.h1_chunked = true;
    stream.h1_content_length = -1;
    guard try_serialize_http1_headers(res, stream.server_name[..], hdr_buf, 0, 0) else {
        return server::StreamWriteStatus.Error;
    }
    return server::StreamWriteStatus.Ok;
}

fn stream_begin_http1(stream: server::ResponseStream&, res: http::Response&) -> server::StreamWriteStatus {
    if res.status_code == 0 { res.status_code = rfc::STATUS_OK; }
    let is_empty = rfc::is_empty_body_status(res.status_code);
    var hdr_buf: u8[..8192] = [];
    if is_empty {
        stream.h1_chunked = false;
        stream.h1_content_length = 0;
        guard try_serialize_http1_headers(res, stream.server_name[..], hdr_buf, 0, 0) else {
            return server::StreamWriteStatus.Error;
        }
        let st_empty = stream_emit_wire_parts(stream, hdr_buf[..], "");
        guard st_empty == server::StreamWriteStatus.Ok else { return st_empty; }
        stream.headers_sent = true;
        stream.ended = true;
        return server::StreamWriteStatus.Ok;
    }
    let has_te = http::has_header(res, rfc::HEADER_TRANSFER_ENCODING);
    let has_cl = http::has_header(res, rfc::HEADER_CONTENT_LENGTH);
    let prep_st = if !has_te && has_cl {
        stream_begin_http1_fixed(stream, res, hdr_buf)
    } else {
        stream_begin_http1_chunked(stream, res, has_te, hdr_buf)
    };
    guard prep_st == server::StreamWriteStatus.Ok else { return prep_st; }
    let st = stream_emit_wire_parts(stream, hdr_buf[..], "");
    guard st == server::StreamWriteStatus.Ok else { return st; }
    stream.headers_sent = true;
    return server::StreamWriteStatus.Ok;
}

fn stream_emit_h2_frame(
    stream:     server::ResponseStream&,
    frame_type: u8,
    flags:      u8,
    payload:    const u8[:],
) -> server::StreamWriteStatus {
    let fhdr = http2::FrameHeader {
        length:     payload.len as u32,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream.h2_stream_id,
    };
    var raw_hdr: u8[9] = [0; 9];
    http2::encode_frame_header(fhdr, raw_hdr);
    let st = stream_emit_wire_parts(stream, raw_hdr[..], payload);
    guard st == server::StreamWriteStatus.Ok else { return st; }
    stream.frames_emitted += 1;
    return server::StreamWriteStatus.Ok;
}

fn stream_encode_header_pair(
    is_h3:     bool,
    dt:        http2::DynamicTable&,
    hdr_block: u8[..8192]&,
    name:      const u8[:],
    val:       const u8[:],
) -> bool {
    if is_h3 { return http3::encode_qpack_field(hdr_block, name, val, true); }
    return http2::encode_hpack_field(dt, hdr_block, name, val, http2::HpackIndexing.None, true);
}

fn stream_encode_binary_headers(
    stream:    const server::ResponseStream&,
    res:       http::Response&,
    is_h3:     bool,
    hdr_block: u8[..8192]&,
) -> bool {
    if res.status_code == 0 { res.status_code = rfc::STATUS_OK; }
    if is_h3 {
        // RFC 9204 Section 4.5.1: Static-only QPACK prefix (RIC = 0, DeltaBase = 0).
        guard hdr_block.try_push(0x00) && hdr_block.try_push(0x00) else { return false; }
    }
    var dt = http2::new_dynamic_table(0);
    var status_str: u8[..16] = [];
    res.status_code.format_i64_dec(status_str);
    guard stream_encode_header_pair(is_h3, dt, hdr_block, ":status", status_str[..]) else { return false; }
    if stream.server_name.len > 0 && !http::has_header(res, "server") {
        let _ = stream_encode_header_pair(is_h3, dt, hdr_block, "server", stream.server_name[..]);
    }
    for &e in res.headers.entries {
        let name = http::entry_name(res.headers, e);
        let val = http::entry_value(res.headers, e);
        guard !stream_is_hop_by_hop_header(name) else { continue; }
        var lower: u8[..256] = [];
        guard name.len > 0 && name.len <= lower.cap else { return false; }
        name.to_lower_ascii(lower);
        guard stream_encode_header_pair(is_h3, dt, hdr_block, lower[..], val) else { return false; }
    }
    return true;
}

fn stream_begin_http2(stream: server::ResponseStream&, res: http::Response&) -> server::StreamWriteStatus {
    var hpack_block: u8[..8192] = [];
    guard stream_encode_binary_headers(stream, res, false, hpack_block) else {
        return server::StreamWriteStatus.Error;
    }
    let is_empty = rfc::is_empty_body_status(res.status_code);
    let flags: u8 = if is_empty {
        rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM
    } else {
        rfc::H2_FLAG_END_HEADERS
    };
    let st = stream_emit_h2_frame(stream, rfc::H2_FRAME_HEADERS, flags, hpack_block[..]);
    guard st == server::StreamWriteStatus.Ok else { return st; }
    stream.headers_sent = true;
    if is_empty { stream.ended = true; }
    return server::StreamWriteStatus.Ok;
}

fn stream_begin_http3(stream: server::ResponseStream&, res: http::Response&) -> server::StreamWriteStatus {
    var qpack_block: u8[..8192] = [];
    guard stream_encode_binary_headers(stream, res, true, qpack_block) else {
        return server::StreamWriteStatus.Error;
    }
    var h3_hdr: u8[..16] = [];
    guard http3::encode_frame_header(h3_hdr, rfc::H3_FRAME_HEADERS, qpack_block.len as u64) else {
        return server::StreamWriteStatus.Error;
    }
    let hdr_wire_len = goose_core::add_sat_u64(h3_hdr.len as u64, qpack_block.len as u64);
    let conn_cr = quic::remaining_conn_credit(stream.quic_flow);
    let strm_cr = quic::remaining_stream_credit(stream.quic_stream);
    guard hdr_wire_len <= conn_cr && hdr_wire_len <= strm_cr else {
        return server::StreamWriteStatus.WouldBlock;
    }
    let st = stream_emit_wire_parts(stream, h3_hdr[..], qpack_block[..]);
    guard st == server::StreamWriteStatus.Ok else { return st; }
    guard quic::record_send(
        stream.quic_flow, stream.quic_stream, stream.quic_stream.bytes_sent, hdr_wire_len,
    ) else {
        return server::StreamWriteStatus.Error;
    }
    stream.headers_sent = true;
    stream.frames_emitted += 1;
    if rfc::is_empty_body_status(res.status_code) {
        let _, _ = quic::on_send_data(stream.quic_stream, stream.quic_stream.bytes_sent, 0, true);
        stream.h3_fin_emitted = true;
        stream.ended = true;
    }
    return server::StreamWriteStatus.Ok;
}

// ---- HTTP/1.1 Streaming Body Writer (Zero 16 KB Ceiling + Partial Offset) --

fn stream_h1_queue_crlf(stream: server::ResponseStream&) -> server::StreamWriteStatus {
    stream.h1_need_chunk_crlf = false;
    let w = server::cork_send_raw(stream.cork.sock_fd, "\r\n");
    if w == 2 { return server::StreamWriteStatus.Ok; }
    if w == 1 {
        let _ = stream.h1_pending_ctrl.try_set("\n");
        stream.h1_pending_ctrl_pos = 0;
        return server::StreamWriteStatus.WouldBlock;
    }
    if w == server::CORK_WOULD_BLOCK || w == 0 {
        let _ = stream.h1_pending_ctrl.try_set("\r\n");
        stream.h1_pending_ctrl_pos = 0;
        return server::StreamWriteStatus.WouldBlock;
    }
    stream.closed = true;
    return server::StreamWriteStatus.Error;
}

fn stream_h1_continue_partial_chunk(
    stream: server::ResponseStream&,
    chunk:  const u8[:],
) -> i64, server::StreamWriteStatus {
    let rem = stream.h1_in_chunk_rem;
    guard rem > 0 && chunk.len > 0 else { return 0, server::StreamWriteStatus.Ok; }
    let to_send = if chunk.len < rem { chunk.len } else { rem };
    guard to_send >= 0 && to_send <= chunk.len else { return 0, server::StreamWriteStatus.Error; }
    let sent = server::cork_send_raw(stream.cork.sock_fd, chunk[..to_send]);
    if sent == server::CORK_WOULD_BLOCK || sent == 0 { return 0, server::StreamWriteStatus.WouldBlock; }
    if sent < 0 {
        stream.closed = true;
        return 0, server::StreamWriteStatus.Error;
    }
    let sent_i64 = sent as i64;
    stream.h1_in_chunk_rem = goose_core::sub_sat_i64(stream.h1_in_chunk_rem, sent_i64);
    stream.body_bytes_sent = goose_core::add_sat_u64(stream.body_bytes_sent, sent_i64 as u64);
    if stream.h1_in_chunk_rem > 0 {
        return sent_i64, server::StreamWriteStatus.WouldBlock;
    }
    if stream.h1_need_chunk_crlf {
        let crlf_st = stream_h1_queue_crlf(stream);
        if crlf_st != server::StreamWriteStatus.Ok { return sent_i64, crlf_st; }
    }
    return sent_i64, server::StreamWriteStatus.Ok;
}

fn stream_h1_write_fixed(stream: server::ResponseStream&, chunk: const u8[:]) -> i64, server::StreamWriteStatus {
    var rem_allowed = chunk.len;
    if stream.h1_content_length >= 0 {
        let already = stream.body_bytes_sent as i64;
        guard already <= stream.h1_content_length else { return 0, server::StreamWriteStatus.Error; }
        let cl_rem = goose_core::sub_sat_i64(stream.h1_content_length, already);
        guard chunk.len <= cl_rem else { return 0, server::StreamWriteStatus.Error; }
        rem_allowed = min(chunk.len, cl_rem);
    }
    if stream.cork.sock_fd <= 0 {
        let avail = stream.cork.buffer.cork_available();
        guard avail > 0 else { return 0, server::StreamWriteStatus.WouldBlock; }
        let take = min(rem_allowed, avail);
        let _ = stream.cork.buffer.cork_write(chunk[..take]);
        stream.body_bytes_sent = goose_core::add_sat_u64(stream.body_bytes_sent, take as u64);
        return take, if take < rem_allowed {
            server::StreamWriteStatus.WouldBlock
        } else {
            server::StreamWriteStatus.Ok
        };
    }
    let w = server::server_cork_write(stream.cork, chunk[..rem_allowed]);
    if w == server::CORK_WOULD_BLOCK || w == 0 { return 0, server::StreamWriteStatus.WouldBlock; }
    if w < 0 {
        stream.closed = true;
        return 0, server::StreamWriteStatus.Error;
    }
    let w_i64 = w as i64;
    stream.body_bytes_sent = goose_core::add_sat_u64(stream.body_bytes_sent, w_i64 as u64);
    return w_i64, if w_i64 < rem_allowed { server::StreamWriteStatus.WouldBlock } else { server::StreamWriteStatus.Ok };
}

fn stream_h1_write_chunked_sans_io(
    stream: server::ResponseStream&,
    chunk:  const u8[:],
) -> i64, server::StreamWriteStatus {
    let total = chunk.len;
    var offset: i64 = 0;
    while offset < total {
        let avail = stream.cork.buffer.cork_available();
        // Reserve up to 12 bytes for `<hex>\r\n` + `\r\n` framing overhead.
        guard avail > 12 else { return offset, server::StreamWriteStatus.WouldBlock; }
        let rem = total - offset;
        let space = avail - 12;
        let take = if rem < space { rem } else { space };
        let end_off = offset + take;
        guard offset >= 0 && end_off >= offset && end_off <= chunk.len else { break; }
        var chdr: u8[..24] = [];
        (take as u64).format_u64_hex(chdr, false);
        chdr.append("\r\n");
        let _ = stream.cork.buffer.cork_write(chdr[..]);
        let _ = stream.cork.buffer.cork_write(chunk[offset..end_off]);
        let _ = stream.cork.buffer.cork_write("\r\n");
        offset = end_off;
        stream.body_bytes_sent += take as u64;
        stream.frames_emitted += 1;
    }
    return offset, server::StreamWriteStatus.Ok;
}

fn stream_h1_write_chunked_direct(
    stream: server::ResponseStream&,
    chdr:   const u8[:],
    sub:    const u8[:],
) -> i64, server::StreamWriteStatus {
    let w1 = server::cork_send_raw2(stream.cork.sock_fd, chdr, sub);
    if w1 == server::CORK_WOULD_BLOCK || w1 == 0 { return 0, server::StreamWriteStatus.WouldBlock; }
    if w1 < 0 {
        stream.closed = true;
        return 0, server::StreamWriteStatus.Error;
    }
    let sent = w1 as i64;
    if sent < chdr.len {
        let _ = stream.h1_pending_ctrl.try_set(chdr[sent..]);
        stream.h1_pending_ctrl_pos = 0;
        stream.h1_in_chunk_rem = sub.len;
        stream.h1_need_chunk_crlf = true;
        stream.frames_emitted = goose_core::add_sat_u64(stream.frames_emitted, 1);
        return 0, server::StreamWriteStatus.WouldBlock;
    }
    let body_sent = goose_core::sub_sat_i64(sent, chdr.len);
    stream.body_bytes_sent = goose_core::add_sat_u64(stream.body_bytes_sent, body_sent as u64);
    stream.frames_emitted = goose_core::add_sat_u64(stream.frames_emitted, 1);
    if body_sent < sub.len {
        stream.h1_in_chunk_rem = goose_core::sub_sat_i64(sub.len, body_sent);
        stream.h1_need_chunk_crlf = true;
        return body_sent, server::StreamWriteStatus.WouldBlock;
    }
    let crlf_st = stream_h1_queue_crlf(stream);
    if crlf_st == server::StreamWriteStatus.Error { return body_sent, server::StreamWriteStatus.Error; }
    return body_sent, server::StreamWriteStatus.Ok;
}

fn stream_end_http1(stream: server::ResponseStream&) -> server::StreamWriteStatus {
    let ctrl_st = stream_flush_pending_ctrl(stream);
    guard ctrl_st == server::StreamWriteStatus.Ok else { return ctrl_st; }
    guard stream.h1_in_chunk_rem == 0 else { return server::StreamWriteStatus.Error; }
    if stream.h1_need_chunk_crlf {
        let cr_st = stream_h1_queue_crlf(stream);
        guard cr_st == server::StreamWriteStatus.Ok else { return cr_st; }
    }
    if stream.h1_chunked {
        return stream_emit_wire_parts(stream, "0\r\n\r\n", "");
    }
    if stream.h1_content_length >= 0 {
        guard (stream.body_bytes_sent as i64) == stream.h1_content_length else {
            return server::StreamWriteStatus.Error;
        }
    }
    return server::StreamWriteStatus.Ok;
}

fn stream_write_http1(stream: server::ResponseStream&, chunk: const u8[:]) -> i64, server::StreamWriteStatus {
    let ctrl_st = stream_flush_pending_ctrl(stream);
    guard ctrl_st == server::StreamWriteStatus.Ok else { return 0, ctrl_st; }
    if !stream.h1_chunked { return stream_h1_write_fixed(stream, chunk); }
    if stream.cork.sock_fd <= 0 { return stream_h1_write_chunked_sans_io(stream, chunk); }

    var offset: i64 = 0;
    if stream.h1_in_chunk_rem > 0 {
        let n_cont, st_cont = stream_h1_continue_partial_chunk(stream, chunk);
        offset = n_cont;
        if st_cont != server::StreamWriteStatus.Ok || offset >= chunk.len { return offset, st_cont; }
    }
    if stream.h1_need_chunk_crlf {
        let st_cr = stream_h1_queue_crlf(stream);
        guard st_cr == server::StreamWriteStatus.Ok else { return offset, st_cr; }
    }

    guard offset >= 0 && offset < chunk.len else { return offset, server::StreamWriteStatus.Ok; }
    let sub = chunk[offset..];
    var chdr: u8[..24] = [];
    (sub.len as u64).format_u64_hex(chdr, false);
    chdr.append("\r\n");
    let frame_len = goose_core::add_sat_i64(goose_core::add_sat_i64(chdr.len, sub.len), 2);
    if frame_len > stream.cork.buffer.cork_available() {
        let fl_st = server::stream_flush(stream);
        guard fl_st == server::StreamWriteStatus.Ok else { return offset, fl_st; }
        if frame_len >= core::CORK_BUFFER_CAP {
            let n_dir, st_dir = stream_h1_write_chunked_direct(stream, chdr[..], sub);
            return goose_core::add_sat_i64(offset, n_dir), st_dir;
        }
    }
    let _ = stream.cork.buffer.cork_write(chdr[..]);
    let _ = stream.cork.buffer.cork_write(sub);
    let _ = stream.cork.buffer.cork_write("\r\n");
    stream.body_bytes_sent = goose_core::add_sat_u64(stream.body_bytes_sent, sub.len as u64);
    stream.frames_emitted = goose_core::add_sat_u64(stream.frames_emitted, 1);
    return chunk.len, server::StreamWriteStatus.Ok;
}

// ---- HTTP/2 Streaming Body Writer (Two-Level Flow Control) -----------------

fn clamp_stream_payload_len(
    rem:         i64,
    limit:       i64,
    stream:      const server::ResponseStream&,
    hdr_reserve: i64,
) -> i64 {
    guard limit > 0 && rem > 0 else { return 0; }
    var flen = if rem < limit { rem } else { limit };
    if stream.cork.sock_fd <= 0 {
        let avail = stream.cork.buffer.cork_available();
        guard avail > hdr_reserve else { return 0; }
        let max_pay = avail - hdr_reserve;
        if max_pay < flen { flen = max_pay; }
    }
    return flen;
}

fn stream_write_http2(stream: server::ResponseStream&, chunk: const u8[:]) -> i64, server::StreamWriteStatus {
    let total = chunk.len;
    var offset: i64 = 0;
    let cork_avail = goose_core::sub_sat_i64(core::CORK_BUFFER_CAP, 1);
    let max_cork_h2 = goose_core::sub_sat_i64(cork_avail, rfc::H2_FRAME_HEADER_LEN);
    let max_frame = min(clamp(stream.h2_max_frame_size as i64, 16384, 16777215), max_cork_h2);
    while offset < total {
        let quota = min(max(0, stream.h2_conn_send_window), max(0, stream.h2_stream_send_window));
        let flen = clamp_stream_payload_len(total - offset, min(max_frame, quota), stream, rfc::H2_FRAME_HEADER_LEN);
        let end_off = offset + flen;
        guard flen > 0 && offset >= 0 && end_off >= offset && end_off <= chunk.len else {
            return offset, server::StreamWriteStatus.WouldBlock;
        }
        let st = stream_emit_h2_frame(stream, rfc::H2_FRAME_DATA, 0, chunk[offset..end_off]);
        guard st == server::StreamWriteStatus.Ok else { return offset, st; }
        // RFC 9113 Section 6.9.1: Atomically deduct connection and stream send windows.
        stream.h2_conn_send_window -= flen;
        stream.h2_stream_send_window -= flen;
        offset = end_off;
        stream.body_bytes_sent += flen as u64;
    }
    return offset, server::StreamWriteStatus.Ok;
}

// ---- HTTP/3 Streaming Body Writer (QUIC Flow Control) ----------------------

inline fn h3_max_data_payload_for_credit(credit: i64) -> i64 {
    if credit < 3 { return 0; }
    if credit <= 65 { return credit - 2; }
    if credit <= 16386 { return credit - 3; }
    if credit <= 1073741828 { return credit - 5; }
    return credit - 9;
}

fn stream_write_http3(stream: server::ResponseStream&, chunk: const u8[:]) -> i64, server::StreamWriteStatus {
    let total = chunk.len;
    var offset: i64 = 0;
    let max_cork_h3 = goose_core::sub_sat_i64(goose_core::sub_sat_i64(core::CORK_BUFFER_CAP, 1), 10);
    while offset < total {
        let conn_cr = quic::remaining_conn_credit(stream.quic_flow);
        let strm_cr = quic::remaining_stream_credit(stream.quic_stream);
        let credit = min(min(conn_cr, strm_cr), 0x7FFFFFFF) as i64;
        let max_pay = h3_max_data_payload_for_credit(credit);
        let flen = clamp_stream_payload_len(total - offset, min(max_pay, max_cork_h3), stream, 10);
        let end_off = offset + flen;
        guard flen > 0 && offset >= 0 && end_off >= offset && end_off <= chunk.len else {
            return offset, server::StreamWriteStatus.WouldBlock;
        }
        var h3_hdr: u8[..16] = [];
        guard http3::encode_frame_header(h3_hdr, rfc::H3_FRAME_DATA, flen as u64) else {
            return offset, server::StreamWriteStatus.Error;
        }
        let wire_len = (h3_hdr.len as u64) + (flen as u64);
        guard wire_len <= conn_cr && wire_len <= strm_cr else {
            return offset, server::StreamWriteStatus.WouldBlock;
        }
        let st = stream_emit_wire_parts(stream, h3_hdr[..], chunk[offset..end_off]);
        guard st == server::StreamWriteStatus.Ok else { return offset, st; }
        guard quic::record_send(
            stream.quic_flow, stream.quic_stream, stream.quic_stream.bytes_sent, wire_len,
        ) else {
            return offset, server::StreamWriteStatus.Error;
        }
        offset = end_off;
        stream.body_bytes_sent += flen as u64;
        stream.frames_emitted += 1;
    }
    return offset, server::StreamWriteStatus.Ok;
}

inline fn calc_window_threshold(window_size: u64, pct: u32) -> u64 {
    return max(goose_core::mul_sat_u64(window_size, pct) / 100, 1);
}

fn replenish_single_window(
    protocol:       server::WindowProtocol,
    window_size:    u64,
    threshold_pct:  u32,
    unacked_bytes:  u64&,
    advertised_max: u64&,
) -> u64, bool {
    let thresh = calc_window_threshold(window_size, threshold_pct);
    guard unacked_bytes >= thresh else { return 0, false; }
    let pending = unacked_bytes;
    let delta = if protocol == server::WindowProtocol.Http2 {
        min(pending, rfc::H2_MAX_WINDOW_SIZE)
    } else {
        pending
    };
    let next_max = min(goose_core::add_sat_u64(advertised_max, delta), rfc::QUIC_VARINT_MAX);
    guard next_max > advertised_max else { return 0, false; }
    advertised_max = next_max;
    unacked_bytes = goose_core::sub_sat_u64(unacked_bytes, delta);
    let reported = if protocol == server::WindowProtocol.Http3 { next_max } else { delta };
    return reported, true;
}
