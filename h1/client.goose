// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Minimal Zero-Copy HTTP/1.1 Client (RFC 9112) ===
//
// Module map:
//   request  -> encode_client_request -> <Io>.send_all
//   response -> <Io>.recv_slice -> parse_response_view[_with_end]
//            -> ResponseHeadView (optional decode_chunked_in_place)
//   driver   -> exchange_stream (skips up to MAX_H1_INTERIM_RESPONSES 1xx)
//
// Usage:
//   var rx: u8[..4096] = [];
//   let res, ok = wing_h1::exchange_stream(
//       io, "GET", "/health", "127.0.0.1", "", "", rx);

// Minimal zero-copy HTTP/1.1 client wire encoder and response parser (RFC 9112).
// Operates over any `<Io>` stream (`TcpStream` or `MemoryStream`) without TLS/H2/H3/cookie bloat.
namespace wing_h1;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import .transport;
import .wire;

namespace core = wing_core;

const MAX_H1_INTERIM_RESPONSES: i64 = 16;

// ~640-byte zero-copy view over a parsed HTTP/1.1 response inside a caller receive buffer.
struct ResponseHeadView {
    raw:            const u8[:]       = "",
    status_code:    u16               = 0,
    headers:        HeaderSlice[..64] = [],
    body:           const u8[:]       = "",
    content_length: i64               = 0,
    flags:          u16               = 0,
}

// Looks up the first response header matching `name` (case-insensitive) as a zero-copy slice.
fn header(res: const ResponseHeadView&, name: const u8[:]) -> const u8[:] {
    for i in res.headers.len {
        let hs = res.headers[i];
        if goose_core::eq_ascii_fold(header_slice_name(res.raw, hs), name) {
            return header_slice_val(res.raw, hs);
        }
    }
    return "";
}

// Tells resolve_response_body_bounds and parse_response_view_with_end whether the peer has
// closed the stream for close-delimited (no Content-Length, no chunked TE) HTTP/1.x responses.
enum ResponseFramingEnd {
    // More bytes may still arrive; close-delimited bodies return ParseStatus.Incomplete.
    Streaming,
    // Peer reached EOF; close-delimited bodies complete using all remaining bytes in wire.
    Eof,
}

// Validates that an extra-headers wire block consists solely of CRLF-terminated `Name: Value` lines
// with no empty lines (preventing request smuggling), no bare CR/LF, and no disallowed CTL bytes.
fn is_valid_extra_headers_block(extra_hdrs: const u8[:]) -> bool {
    guard extra_hdrs.len > 0 else { return true; }
    guard goose_core::ends_with(extra_hdrs, "\r\n") && !has_bare_cr_or_lf(extra_hdrs) else {
        return false;
    }
    let total_len = extra_hdrs.len;
    var cursor: i64 = 0;
    while cursor >= 0 && cursor < total_len {
        let rel = goose_core::find_crlf(extra_hdrs[cursor..]);
        guard rel > 0 && rel <= total_len - cursor else { return false; }
        let line_end = cursor + rel;
        guard line_end > cursor && line_end <= extra_hdrs.len else { return false; }
        let name, val, has_col = goose_core::split_once_byte(extra_hdrs[cursor..line_end], ':');
        guard has_col &&
              is_valid_token(name) &&
              is_valid_field_value(val) &&
              !goose_core::eq_ascii_fold(name, "host") &&
              !goose_core::eq_ascii_fold(name, "content-length") &&
              !goose_core::eq_ascii_fold(name, "transfer-encoding") else {
            return false;
        }
        cursor = line_end + 2;
    }
    return true;
}

// Serializes an HTTP/1.1 client request into `out` (RFC 9112 Section 3).
// Rejects CRLF injection and rolls back `out` on capacity overflow.
//
// Example:
//   encode_client_request("GET", "/health", "127.0.0.1", "", "", out)
//   returns: true, out = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
fn encode_client_request<B>(
    method:     const u8[:],
    target:     const u8[:],
    host:       const u8[:],
    extra_hdrs: const u8[:],
    body:       const u8[:],
    out:        B&,
) -> bool {
    let eff_target = if target.len > 0 { target } else { "/" };
    guard is_valid_token(method) &&
          is_valid_request_target(eff_target, method) &&
          url::is_valid_http_host_header(host) &&
          is_valid_extra_headers_block(extra_hdrs) else {
        return false;
    }

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard buf_append(out, method) &&
          buf_append(out, " ") &&
          buf_append(out, eff_target) &&
          buf_append(out, " HTTP/1.1\r\nHost: ") &&
          buf_append(out, host) &&
          buf_append(out, "\r\n") else {
        return false;
    }

    if body.len > 0 {
        var cl_buf: u8[..24] = [];
        goose_core::format_i64_dec(body.len, cl_buf);
        guard buf_append(out, "Content-Length: ") &&
              buf_append(out, cl_buf[..]) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }

    guard buf_append(out, extra_hdrs) &&
          buf_append(out, "\r\n") &&
          buf_append(out, body) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses an HTTP/1.x status line (`HTTP/1.x NNN reason`) into `res`.
//
// Example:
//   line = "HTTP/1.1 200 OK"
//   returns: true, res.status_code = 200
fn parse_status_line(line: const u8[:], res: ResponseHeadView&) -> bool {
    guard line.len >= 12 else { return false; }
    let ver, rest, has_sp1 = goose_core::split_once_byte(line, ' ');
    guard has_sp1 && (ver == "HTTP/1.1" || ver == "HTTP/1.0") else { return false; }
    let code_str, reason, has_sp2 = goose_core::split_once_byte(rest, ' ');
    let sc_part = if has_sp2 { code_str } else { rest };
    guard sc_part.len == 3 else { return false; }
    let sc, ok_sc = goose_core::parse_u32_dec(sc_part);
    guard ok_sc && sc >= 100 && sc <= 599 else { return false; }
    if has_sp2 {
        guard is_valid_field_value(reason) else { return false; }
    }
    res.status_code = sc as u16;
    if ver == "HTTP/1.0" {
        res.flags = res.flags | H1_FLAG_HTTP10;
    }
    return true;
}

fn record_response_header_line(
    wire:       const u8[:],
    line_start: i64,
    line_end:   i64,
    res:        ResponseHeadView&,
) -> ParseStatus {
    guard line_start >= 0 && line_start < line_end && line_end <= wire.len && line_end <= MAX_H1_HEAD_BYTES else {
        return ParseStatus.BadRequest;
    }
    let line = wire[line_start..line_end];
    let col = goose_core::index_of_byte(line, ':');
    guard col > 0 && col < line.len else { return ParseStatus.BadRequest; }
    let name = line[..col];
    guard is_valid_token(name) else { return ParseStatus.BadRequest; }
    let vs = col + 1;
    guard vs > 0 && vs <= line.len else { return ParseStatus.BadRequest; }
    let raw_val = line[vs..];
    let lead = goose_core::trim_lws_start(raw_val);
    let trimmed = goose_core::trim_lws_end(lead);
    guard is_valid_field_value(trimmed) else { return ParseStatus.BadRequest; }

    let lead_skip = goose_core::sub_sat_i64(raw_val.len, lead.len);
    let v_base = goose_core::add_sat_i64(line_start, goose_core::add_sat_i64(col, 1));
    let v_start = goose_core::add_sat_i64(v_base, lead_skip);
    let v_end = goose_core::add_sat_i64(v_start, trimmed.len);
    let hs = HeaderSlice {
        name_start: line_start as u16,
        name_end:   goose_core::add_sat_i64(line_start, col) as u16,
        val_start:  v_start as u16,
        val_end:    v_end as u16,
    };
    guard buf_push(res.headers, hs) else { return ParseStatus.HeadersTooLarge; }
    return apply_response_framing_header(name, trimmed, res);
}

fn apply_response_framing_header(name: const u8[:], val: const u8[:], res: ResponseHeadView&) -> ParseStatus {
    if goose_core::eq_ascii_fold(name, "content-length") {
        return apply_content_length_header(val, res.flags, res.content_length);
    }
    if goose_core::eq_ascii_fold(name, "transfer-encoding") {
        return apply_transfer_encoding_header(val, res.flags);
    }
    if goose_core::eq_ascii_fold(name, "connection") && header_value_has_token(val, "close") {
        res.flags = res.flags | H1_FLAG_CONN_CLOSE;
    }
    return ParseStatus.Complete;
}

// Loops through all response header lines inside `wire[start..hdr_end]` and records offset spans into `res`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n", start = 17, hdr_end = 34
//   returns: ParseStatus.Complete, res.headers.len = 1
fn collect_response_headers(wire: const u8[:], start: i64, hdr_end: i64, res: ResponseHeadView&) -> ParseStatus {
    var cursor = start;
    guard cursor >= 0 && hdr_end <= wire.len else { return ParseStatus.BadRequest; }
    while cursor >= 0 && cursor < hdr_end {
        let rem = hdr_end - cursor;
        let rel = goose_core::find_crlf(wire[cursor..hdr_end]);
        let line_end = if rel >= 0 && rel <= rem { cursor + rel } else { hdr_end };
        let st = record_response_header_line(wire, cursor, line_end, res);
        guard st == ParseStatus.Complete else { return st; }
        if rel < 0 || hdr_end - line_end < 2 { break; }
        cursor = line_end + 2;
    }
    return ParseStatus.Complete;
}

// Resolves response body framing bounds (empty-body status, chunked, Content-Length, or EOF).
fn resolve_response_body_bounds(
    wire:        const u8[:],
    body_start:  i64,
    is_head_req: bool,
    end_mode:    ResponseFramingEnd,
    res:         ResponseHeadView&,
) -> i64, ParseStatus {
    guard body_start >= 0 && body_start <= wire.len else { return 0, ParseStatus.Incomplete; }
    if is_head_req || is_empty_body_status(res.status_code) {
        return body_start, ParseStatus.Complete;
    }
    if (res.flags & H1_FLAG_HAS_TE) != 0 && (res.flags & H1_FLAG_TE_CHUNKED) != 0 {
        let chunk_consumed, c_st = scan_chunked_framing(wire[body_start..]);
        guard c_st == ParseStatus.Complete else { return 0, c_st; }
        let total = goose_core::add_sat_i64(body_start, chunk_consumed);
        guard chunk_consumed >= 0 && total >= body_start && total <= wire.len else {
            return 0, ParseStatus.BadRequest;
        }
        res.body = wire[body_start..total];
        return total, ParseStatus.Complete;
    }
    if (res.flags & H1_FLAG_HAS_CL) != 0 {
        let total = goose_core::add_sat_i64(body_start, res.content_length);
        guard res.content_length >= 0 && total >= body_start && total <= wire.len else {
            return 0, ParseStatus.Incomplete;
        }
        res.body = wire[body_start..total];
        return total, ParseStatus.Complete;
    }
    guard end_mode == ResponseFramingEnd.Eof else { return 0, ParseStatus.Incomplete; }
    res.body = wire[body_start..];
    return wire.len, ParseStatus.Complete;
}

// Parses the status line and response headers in `wire[..hdr_end]` into a `ResponseHeadView`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong", hdr_end = 36
//   returns: ResponseHeadView { status_code: 200, .. }, ParseStatus.Complete
fn parse_response_head_block(wire: const u8[:], hdr_end: i64) -> ResponseHeadView, ParseStatus {
    var empty = ResponseHeadView { .. };
    guard hdr_end >= 0 && hdr_end <= wire.len else { return empty, ParseStatus.BadRequest; }
    let head = wire[..hdr_end];
    guard !has_bare_cr_or_lf(head) else { return empty, ParseStatus.BadRequest; }
    let sl_end = goose_core::find_crlf(head);
    let status_line = if sl_end >= 0 && sl_end <= head.len { head[..sl_end] } else { head };
    var res = ResponseHeadView { raw: wire, .. };
    guard parse_status_line(status_line, res) else { return empty, ParseStatus.BadRequest; }
    if sl_end >= 0 {
        let hdr_start = goose_core::add_sat_i64(sl_end, 2);
        let h_st = collect_response_headers(wire, hdr_start, hdr_end, res);
        guard h_st == ParseStatus.Complete else { return empty, h_st; }
    }
    return res, ParseStatus.Complete;
}

// Parses a raw HTTP/1.1 wire response into a zero-copy `ResponseHeadView` over `wire` (RFC 9112).
// Unlike parse_response_view (which always assumes EOF), close-delimited responses complete
// only when `end_mode == ResponseFramingEnd.Eof`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong", is_head_req = false, end_mode = Eof
//   returns: ResponseHeadView { status_code: 200, body: "pong", .. }, 42, ParseStatus.Complete
fn parse_response_view_with_end(
    wire:        const u8[:],
    is_head_req: bool,
    end_mode:    ResponseFramingEnd,
) -> ResponseHeadView, i64, ParseStatus {
    var empty = ResponseHeadView { .. };
    guard wire.len > 0 else { return empty, 0, ParseStatus.Incomplete; }
    let hdr_end = goose_core::fast_find_crlfcrlf(wire);
    if hdr_end < 0 {
        let st = if wire.len > MAX_H1_HEAD_BYTES { ParseStatus.HeadersTooLarge } else { ParseStatus.Incomplete };
        return empty, 0, st;
    }
    let body_start = goose_core::add_sat_i64(hdr_end, 4);
    guard hdr_end <= wire.len && body_start <= MAX_H1_HEAD_BYTES else {
        return empty, 0, ParseStatus.HeadersTooLarge;
    }
    var res, head_st = parse_response_head_block(wire, hdr_end);
    guard head_st == ParseStatus.Complete else { return empty, 0, head_st; }
    let total, b_st = resolve_response_body_bounds(wire, body_start, is_head_req, end_mode, res);
    guard b_st == ParseStatus.Complete else { return empty, 0, b_st; }
    return res, total, ParseStatus.Complete;
}

// Parses a raw HTTP/1.1 wire response into a zero-copy `ResponseHeadView` over `wire` (RFC 9112).
// Shorthand for parse_response_view_with_end(..., ResponseFramingEnd.Eof); use
// parse_response_view_with_end with Streaming while reading incrementally off a socket.
// Returns `(ResponseHeadView, bytes_consumed, ParseStatus)`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong", is_head_req = false
//   returns: ResponseHeadView { status_code: 200, body: "pong", .. }, 42, ParseStatus.Complete
fn parse_response_view(wire: const u8[:], is_head_req: bool) -> ResponseHeadView, i64, ParseStatus {
    return parse_response_view_with_end(wire, is_head_req, ResponseFramingEnd.Eof);
}

inline fn is_interim_status(code: u16) -> bool {
    return code >= 100 && code < 200 && code != 101;
}

inline fn shift_rx_buf<RxBuf>(buf: RxBuf&, consumed: i64) {
    guard consumed > 0 else { return; }
    if consumed >= buf.len {
        buf.clear();
        return;
    }
    let rem = buf.len - consumed;
    for i in rem {
        let src = consumed + i;
        guard i < src && src < buf.len else { break; }
        buf[i] = buf[src];
    }
    buf.resize(rem);
}

// Decodes RFC 9112 chunked body bytes inside `rx_buf[body_start..body_end]` in-place,
// resizing `rx_buf` to the decoded end offset and returning `(decoded_end, ParseStatus)`.
//
// Example:
//   rx_buf = "...\r\n\r\n5\r\nhello\r\n0\r\n\r\n", body_start = 10, body_end = 25
//   returns: 15, ParseStatus.Complete, rx_buf[10..15] == "hello"
fn decode_chunked_in_place<RxBuf>(rx_buf: RxBuf&, body_start: i64, body_end: i64) -> i64, ParseStatus {
    guard body_start >= 0 && body_start <= body_end && body_end <= rx_buf.len else {
        return 0, ParseStatus.BadRequest;
    }
    var cursor = body_start;
    var write_pos = body_start;
    var done_chunks = false;
    while cursor < body_end {
        guard body_end >= 0 && body_end <= rx_buf.len else { return 0, ParseStatus.BadRequest; }
        let d_start, d_end, st = parse_next_chunk_span(rx_buf[..body_end], cursor);
        guard st == ParseStatus.Complete else { return 0, st; }
        if d_start == d_end {
            done_chunks = true;
            break;
        }
        let chunk_len = d_end - d_start;
        guard chunk_len >= 0 && write_pos >= 0 && d_start >= write_pos && d_end <= body_end &&
            chunk_len <= rx_buf.len - write_pos && d_start <= rx_buf.len - chunk_len else {
            return 0, ParseStatus.BadRequest;
        }
        for i in chunk_len {
            let dst_i = write_pos + i;
            let src_i = d_start + i;
            guard dst_i >= 0 && dst_i < rx_buf.len && src_i >= 0 && src_i < rx_buf.len else {
                return 0, ParseStatus.BadRequest;
            }
            rx_buf[dst_i] = rx_buf[src_i];
        }
        write_pos += chunk_len;
    }
    guard done_chunks else { return 0, ParseStatus.Incomplete; }
    guard write_pos >= 0 && write_pos <= body_end && body_end <= rx_buf.len else {
        return 0, ParseStatus.BadRequest;
    }
    let tail_len = rx_buf.len - body_end;
    for i in tail_len {
        let dst_i = write_pos + i;
        let src_i = body_end + i;
        guard dst_i >= 0 && dst_i < rx_buf.len && src_i >= 0 && src_i < rx_buf.len else {
            return 0, ParseStatus.BadRequest;
        }
        rx_buf[dst_i] = rx_buf[src_i];
    }
    rx_buf.resize(write_pos + tail_len);
    return write_pos, ParseStatus.Complete;
}

fn peek_response_action(
    wire:     const u8[:],
    is_head:  bool,
    end_mode: ResponseFramingEnd,
) -> bool, bool, i64, i64, u16, ParseStatus {
    let res, consumed, st = parse_response_view_with_end(wire, is_head, end_mode);
    guard st == ParseStatus.Complete else { return false, false, 0, 0, 0, st; }
    let is_int = is_interim_status(res.status_code);
    let is_ch = (res.flags & H1_FLAG_HAS_TE) != 0 &&
        (res.flags & H1_FLAG_TE_CHUNKED) != 0 &&
        !is_head && !is_empty_body_status(res.status_code);
    let body_start = goose_core::sub_sat_i64(consumed, res.body.len);
    return is_int, is_ch, body_start, consumed, res.flags, ParseStatus.Complete;
}

fn consume_response_from_buf_counted<RxBuf>(
    rx_buf:        RxBuf&,
    is_head:       bool,
    end_mode:      ResponseFramingEnd,
    remaining_1xx: i64&,
) -> ResponseHeadView, ParseStatus {
    var empty = ResponseHeadView { .. };
    while remaining_1xx > 0 {
        let is_int, is_ch, body_start, consumed, flags, st = peek_response_action(rx_buf[..], is_head, end_mode);
        guard st == ParseStatus.Complete else { return empty, st; }
        if is_int {
            remaining_1xx -= 1;
            shift_rx_buf(rx_buf, consumed);
            if rx_buf.len == 0 {
                return empty, ParseStatus.Incomplete;
            }
            continue;
        }
        guard (flags & H1_FLAG_TE_NON_CHUNKED) == 0 else { return empty, ParseStatus.BadRequest; }
        if is_ch {
            let dec_end, dec_st = decode_chunked_in_place(rx_buf, body_start, consumed);
            guard dec_st == ParseStatus.Complete else { return empty, dec_st; }
            guard body_start >= 4 && body_start <= dec_end && dec_end <= rx_buf.len else {
                return empty, ParseStatus.BadRequest;
            }
            var res, head_st = parse_response_head_block(rx_buf[..], body_start - 4);
            guard head_st == ParseStatus.Complete else { return empty, head_st; }
            guard body_start >= 0 && body_start <= dec_end && dec_end <= rx_buf.len else {
                return empty, ParseStatus.BadRequest;
            }
            res.body = rx_buf[body_start..dec_end];
            return res, ParseStatus.Complete;
        }
        let final_res, _, final_st = parse_response_view_with_end(rx_buf[..], is_head, end_mode);
        return final_res, final_st;
    }
    return empty, ParseStatus.BadRequest;
}

// Executes one zero-copy HTTP/1.1 client exchange over `<Io>`, storing raw bytes in `rx_buf`.
// Skips interim `1xx` responses (except `101`), decodes chunked bodies in-place,
// and borrows `ResponseHeadView` from `rx_buf`.
fn exchange_stream<Io, RxBuf>(
    io:         Io&,
    method:     const u8[:],
    target:     const u8[:],
    host:       const u8[:],
    extra_hdrs: const u8[:],
    req_body:   const u8[:],
    rx_buf:     RxBuf&,
    timeout_ms: u32 = 5000,
) -> ResponseHeadView, bool {
    var empty = ResponseHeadView { .. };
    var tx_buf: u8[>..] = [];
    guard encode_client_request(method, target, host, extra_hdrs, req_body, tx_buf) else {
        return empty, false;
    }
    guard send_all(io, tx_buf[..]) else { return empty, false; }

    rx_buf.clear();
    let is_head = method == "HEAD";
    var chunk:   u8[4096] = [0; 4096];
    var rem_1xx: i64      = MAX_H1_INTERIM_RESPONSES;
    loop {
        let recvd = io.recv_slice(chunk[..], timeout_ms);
        if recvd <= 0 {
            if recvd == 0 && rx_buf.len > 0 {
                let res, st = consume_response_from_buf_counted(rx_buf, is_head, ResponseFramingEnd.Eof, rem_1xx);
                return res, st == ParseStatus.Complete;
            }
            return empty, false;
        }
        guard recvd <= chunk.len && buf_append(rx_buf, chunk[..recvd]) else {
            return empty, false;
        }
        let res, st = consume_response_from_buf_counted(rx_buf, is_head, ResponseFramingEnd.Streaming, rem_1xx);
        if st == ParseStatus.Complete {
            return res, true;
        }
        if st != ParseStatus.Incomplete {
            return empty, false;
        }
    }
    return empty, false;
}
