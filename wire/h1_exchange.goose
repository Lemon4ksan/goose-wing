// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/1.1 Pooled Exchange Engine (wire/h1_exchange.goose) ===
//
// Zero-allocation HTTP/1.1 exchange driver over net::PooledConnection with
// HeaderSpan zero-copy parsing, chunked transfer decoding, and bounded drains.
//
// Flow:
//   serialize_h1_request -> send_h1_request -> read_response_headers_into
//   -> parse_response_headers[_spill] (consume up to 5 interim 1xx heads)
//   -> pump_response_body[_spill] (fixed CL | chunked TE | EOF | empty/upgrade)
//   -> optional stream_h1_fixed_body / drain_h1_fixed_body_bounded
//
// Usage:
//   var resp = wing::Response { .. };
//   let ok, keep_alive = wing::execute_h1_exchange(conn, req, url_val, resp);
namespace wing;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.response;
import http.request;
import net.pool;
import net.slowloris;
import net.transport;
import http.headers;
import http.headers.chunked;
import .h1;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// ---- 1. Request Serialization ----------------------------------------------

fn format_request_target<B>(
    req:     const http::Request&,
    url_val: const url::Url&,
    out:     B&,
) -> bool {
    if req.method == "CONNECT" {
        var host_buf: u8[..280] = [];
        url::format_outgoing_host(url_val, host_buf);
        guard host_buf.len > 0 && out.try_append(host_buf[..]) else { return false; }
        guard url_val.port < 0 else { return true; }
        let eff_port = url::effective_port(url_val);
        guard eff_port > 0 && eff_port <= 65535 else { return false; }
        var port_buf: u8[..8] = [];
        goose_core::format_i64_dec(eff_port as i64, port_buf);
        return out.try_push(':') && out.try_append(port_buf[..]);
    }
    let p = url_val.pathname();
    if p.len == 0 {
        guard out.try_append("/") else { return false; }
    } else {
        guard out.try_append(p) else { return false; }
    }
    let q = url_val.search();
    if q.len > 0 {
        guard out.try_append(q) else { return false; }
    }
    return true;
}

// Defense(h1-te-single-chunked): Rejects duplicate Transfer-Encoding entries and non-chunked
// final codings before serialization/send to prevent H1 request framing desync (RFC 9112 Section
// 6.1).
fn validate_h1_outbound_te(headers: const http::HeaderMap&) -> bool, bool {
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

fn serialize_h1_request<B>(
    req:     const http::Request&,
    url_val: const url::Url&,
    out:     B&,
) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    var target_buf: u8[>..] = [];
    guard format_request_target(req, url_val, target_buf) else { return false; }
    let has_cl = http::has_header(req.headers, "Content-Length");
    let has_te, te_ok = validate_h1_outbound_te(req.headers);
    guard te_ok else { return false; }
    let is_connect = req.method[..].eq_ascii_fold("CONNECT");
    guard !(is_connect && (req.body.len > 0 || has_te || has_cl)) else { return false; }
    guard !(req.method[..].eq_ascii_fold("TRACE") && (req.body.len > 0 || has_cl || has_te)) else {
        return false;
    }
    if has_cl {
        let cl_val, ok_cl = http::validate_content_length_value(req.header("Content-Length"));
        guard ok_cl && cl_val == req.body.len else { return false; }
    }
    let needs_zero_cl = req.method[..].eq_ascii_fold(rfc::METHOD_POST) || req.method[..].eq_ascii_fold(rfc::METHOD_PUT);
    var hdrs = req.headers;
    if !has_cl && !has_te && (req.body.len > 0 || needs_zero_cl) {
        var cl_buf: u8[..32] = [];
        req.body.len.format_i64_dec(cl_buf);
        guard http::append_header(hdrs, "Content-Length", cl_buf[..]) else { return false; }
    }
    var host_buf: u8[..280] = [];
    url::format_outgoing_host(url_val, host_buf);
    guard host_buf.len > 0 else { return false; }
    out.clear();
    guard wire::encode_h1_request(
        req.method[..],
        target_buf[..],
        host_buf[..],
        hdrs,
        "",
        wire::H1HeaderFilterMode.PreserveAll,
        out,
    ) else { return false; }
    committed = true;
    return true;
}

// ---- 3. Response Status and Header Parsing ----------------------------------

// Parses 3-digit ASCII status code string into numeric integer (RFC 9112 §4, RFC 9110 §15).
//
// Example:
//   status_str = "200"
//   returns: 200
fn parse_h1_status_code(status_str: const u8[:]) -> i32 {
    guard status_str.len == 3 else { return 0; }
    let val, ok = status_str.parse_u32_dec();
    guard ok && val >= 100 && val <= 599 else { return 0; }
    return val as i32;
}

inline fn is_valid_h1_reason_phrase(reason: const u8[:]) -> bool {
    for b in reason {
        let ok = b == '\t' || b == ' ' || (b >= 0x21 && b != 0x7F);
        guard ok else { return false; }
    }
    return true;
}

// Parses HTTP/1.1 status line: `HTTP/1.1 <status> <reason>\r\n` (RFC 9112 §4).
// Populates resp.protocol and resp.status_code.
//
// Example:
//   line = "HTTP/1.1 200 OK"
//   returns: ok = true, resp.status_code = 200, resp.protocol = "HTTP/1.1"
fn parse_h1_status_line(
    line: const u8[:],
    resp: http::Response&,
) -> bool {
    guard starts_with(line, "HTTP/1.1 ") || starts_with(line, "HTTP/1.0 ") else { return false; }
    guard line.len >= 12 && (line.len == 12 || line[12] == ' ') else { return false; }
    if line.len > 13 {
        guard is_valid_h1_reason_phrase(line[13..]) else { return false; }
    }

    let code = parse_h1_status_code(line[9..12]);
    guard code >= 100 && code <= 599 else { return false; }
    guard resp.protocol.try_set(line[..8]) else { return false; }
    resp.status_code = code;
    return true;
}

// Strips Content-Length if Transfer-Encoding is present to prevent HTTP desync (RFC 9112 §6.1).
//
// Example:
//   resp.headers = [("Transfer-Encoding", "chunked"), ("Content-Length", "10")]
//   returns: Content-Length removed from headers
fn strip_conflicting_content_length(resp: http::Response&) {
    guard http::has_header(resp.headers, "Transfer-Encoding") && http::has_header(resp.headers, "Content-Length") else {
        return;
    }
    resp.had_te_cl_conflict = true;
    http::remove_header_by_name(resp.headers, "content-length");
    resp.presence_mask = resp.presence_mask & (~http::RES_PRESENCE_CONTENT_LENGTH);
}

fn strip_conflicting_content_length_spill(resp: http::Response&, arena: http::OverflowArena&) {
    guard http::has_header_spill(resp.headers, arena, "Transfer-Encoding") &&
        http::has_header_spill(resp.headers, arena, "Content-Length") else {
        return;
    }
    resp.had_te_cl_conflict = true;
    let _ = http::remove_header_spill(resp.headers, arena, "content-length");
    resp.presence_mask = resp.presence_mask & (~http::RES_PRESENCE_CONTENT_LENGTH);
}

// Extracts the next CRLF-terminated header line from `hb` starting at `offset`,
// advancing `offset` past `\r\n` (or to `hb.len` on the final line).
//
// Example:
//   hb = "Host: a\r\nContent-Length: 0", offset = 0
//   returns: "Host: a", ok = true, offset = 9
fn split_next_strict_crlf_line(hb: const u8[:], offset: i64&) -> const u8[:], bool {
    let start = offset;
    guard start >= 0 && start <= hb.len else { return "", false; }
    let rem = hb[start..];
    let rel_nl = rem.index_of_byte('\n');
    if rel_nl < 0 {
        offset = hb.len;
        guard rem.len > 0 && !rem.contains_byte('\r') else { return "", false; }
        return rem, true;
    }
    guard rel_nl >= 2 && rel_nl < rem.len else { return "", false; }
    let cr_idx = rel_nl - 1;
    guard cr_idx >= 0 && cr_idx < rem.len else { return "", false; }
    guard rem[cr_idx] == '\r' else { return "", false; }
    let line = rem[..cr_idx];
    offset = start + rel_nl + 1;
    guard !line.contains_byte('\r') else { return "", false; }
    return line, true;
}

// Example:
//   header_bytes = "Content-Type: text/plain\r\nContent-Length: 5\r\n"
//   returns: ok = true, resp.headers.entries.len = 2
// Defense(h1-header-strict): Rejects bare CR/LF, missing ':', invalid field names/values, and
// conflicting Content-Length headers; removing enables HTTP/1.1 response smuggling and pool
// desync.
fn parse_h1_header_block(
    header_bytes: const u8[:],
    resp:         http::Response&,
) -> bool {
    resp.headers.clear();
    resp.presence_mask = 0;
    resp.had_te_cl_conflict = false;

    let trimmed_hb, has_crlf = header_bytes.strip_suffix("\r\n");
    let hb = if has_crlf { trimmed_hb } else { header_bytes };
    let hb_len = hb.len;
    var offset: i64 = 0;
    while offset < hb_len {
        let line, line_ok = split_next_strict_crlf_line(hb, offset);
        guard line_ok else { return false; }
        let col = line.index_of_byte(':');
        guard col > 0 && col < line.len else { return false; }
        let val_start = col + 1;
        guard val_start >= 0 && val_start <= line.len else { return false; }

        let hname = line[..col];
        let raw_val = line[val_start..];
        let hval = raw_val.trim_lws();

        guard http::is_valid_header_name(hname) && http::is_valid_header_value(hval) else { return false; }
        if hname.eq_ascii_fold("content-length") {
            let cl_u, cl_ok = hval.parse_u64_dec();
            let prev_cl = http::header(resp, "Content-Length");
            guard cl_ok && cl_u <= 0x7FFFFFFFFFFFFFFF && (prev_cl.len == 0 || prev_cl == hval) else {
                return false;
            }
        }
        guard http::append_header(resp.headers, hname, hval) else { return false; }
        http::update_response_presence(resp, hname);
    }
    strip_conflicting_content_length(resp);
    return true;
}

// Parses HTTP/1.x response headers into `resp.headers` with up to 64 KB spill into `arena`.
//
// Example:
//   header_bytes = "Content-Type: text/html\r\nContent-Length: 4\r\n"
//   returns: true, populates resp.headers (and arena if > 8 KB)
fn parse_h1_header_block_spill(
    header_bytes: const u8[:],
    resp:         http::Response&,
    arena:        http::OverflowArena&,
) -> bool {
    resp.headers.clear();
    http::reset_overflow_arena(arena);
    resp.presence_mask = 0;
    resp.had_te_cl_conflict = false;

    let trimmed_hb, has_crlf = header_bytes.strip_suffix("\r\n");
    let hb = if has_crlf { trimmed_hb } else { header_bytes };
    let hb_len = hb.len;
    var offset: i64 = 0;
    while offset < hb_len {
        let line, line_ok = split_next_strict_crlf_line(hb, offset);
        guard line_ok else { return false; }
        let col = line.index_of_byte(':');
        guard col > 0 && col < line.len else { return false; }
        let val_start = col + 1;
        guard val_start >= 0 && val_start <= line.len else { return false; }

        let hname = line[..col];
        let raw_val = line[val_start..];
        let hval = raw_val.trim_lws();

        guard http::is_valid_header_name(hname) && http::is_valid_header_value(hval) else { return false; }
        if hname.eq_ascii_fold("content-length") {
            let cl_u, cl_ok = hval.parse_u64_dec();
            let prev_cl = http::header_spill(resp, arena, "Content-Length");
            guard cl_ok && cl_u <= 0x7FFFFFFFFFFFFFFF && (prev_cl.len == 0 || prev_cl == hval) else {
                return false;
            }
        }
        guard http::append_header_spill(resp.headers, arena, hname, hval) else { return false; }
        http::update_response_presence(resp, hname);
    }
    strip_conflicting_content_length_spill(resp, arena);
    return true;
}

// Splits response header block into status line and headers, parsing both into resp.
//
// Example:
//   header_block = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
//   returns: ok = true, resp.status_code = 200
fn parse_response_headers(header_block: const u8[:], resp: http::Response&) -> bool {
    let trimmed_4, had_4 = header_block.strip_suffix("\r\n\r\n");
    let raw_block = if had_4 {
        trimmed_4
    } else {
        let trimmed_2, had_2 = header_block.strip_suffix("\r\n");
        if had_2 { trimmed_2 } else { header_block }
    };
    let status_cr, headers_part, has_lf = raw_block.split_once_byte('\n');
    if !has_lf {
        guard !raw_block.contains_byte('\r') else { return false; }
        resp.headers.clear();
        resp.presence_mask = 0;
        resp.had_te_cl_conflict = false;
        return parse_h1_status_line(raw_block, resp);
    }
    let status_line, has_cr = status_cr.strip_suffix("\r");
    guard has_cr && status_line.len >= 12 && !status_line.contains_byte('\r') else { return false; }
    guard parse_h1_status_line(status_line, resp) && headers_part.len > 0 else { return false; }
    return parse_h1_header_block(headers_part, resp);
}

// Splits a response header block into status line and headers, spilling oversized fields into `arena`.
//
// Example:
//   header_block = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
//   returns: true, resp.status_code = 200
fn parse_response_headers_spill(
    header_block: const u8[:],
    resp:         http::Response&,
    arena:        http::OverflowArena&,
) -> bool {
    let trimmed_4, had_4 = header_block.strip_suffix("\r\n\r\n");
    let raw_block = if had_4 {
        trimmed_4
    } else {
        let trimmed_2, had_2 = header_block.strip_suffix("\r\n");
        if had_2 { trimmed_2 } else { header_block }
    };
    let status_cr, headers_part, has_lf = raw_block.split_once_byte('\n');
    if !has_lf {
        guard !raw_block.contains_byte('\r') else { return false; }
        resp.headers.clear();
        http::reset_overflow_arena(arena);
        resp.presence_mask = 0;
        resp.had_te_cl_conflict = false;
        return parse_h1_status_line(raw_block, resp);
    }
    let status_line, has_cr = status_cr.strip_suffix("\r");
    guard has_cr && status_line.len >= 12 && !status_line.contains_byte('\r') else { return false; }
    guard parse_h1_status_line(status_line, resp) && headers_part.len > 0 else { return false; }
    return parse_h1_header_block_spill(headers_part, resp, arena);
}

// ---- 4. Body Streaming Pumps ------------------------------------------------

const DEFAULT_MAX_RESPONSE_BODY_BYTES: u64 = 67108864;

inline fn resolve_max_body_bytes(max_body_bytes: u64) -> u64 {
    return if max_body_bytes > 0 { max_body_bytes } else { DEFAULT_MAX_RESPONSE_BODY_BYTES };
}

inline fn calc_body_deadline_ns(timeout_ms: u32) -> i64 {
    let now_ns = (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64;
    let eff_ms: u64 = if timeout_ms > 0 { timeout_ms } else { 30000 };
    let budget_ns = min(goose_core::mul_sat_u64(eff_ms, 1000000), 600000000000) as i64;
    return goose_core::add_sat_i64(now_ns, budget_ns);
}

fn next_body_step_timeout_ms(deadline_ns: i64, timeout_ms: u32) -> u32, bool {
    let now_ns = (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64;
    let rem_ms, ok_t = remaining_deadline_ms(deadline_ns, now_ns);
    guard ok_t else { return 0, false; }
    return if timeout_ms > 0 { min(timeout_ms, rem_ms) } else { rem_ms }, true;
}

fn append_response_body_bounded(resp: http::Response&, chunk: const u8[:], eff_max: u64) -> bool {
    guard chunk.len > 0 else { return true; }
    let cur_len = resp.body.len as u64;
    guard cur_len <= eff_max && (chunk.len as u64) <= eff_max - cur_len else {
        resp.body_limit_exceeded = true;
        resp.body.clear();
        return false;
    }
    resp.body.append(chunk);
    return true;
}

fn pump_h1_fixed_body(
    conn:           net::PooledConnection&,
    bytes_left:     u64&,
    resp:           http::Response&,
    timeout_ms:     u32,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
    deadline_ns:    i64 = 0,
) -> bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    let eff_deadline = if deadline_ns > 0 { deadline_ns } else { calc_body_deadline_ns(timeout_ms) };
    var raw_chunk: u8[4096] = [0; 4096];
    while bytes_left > 0 {
        let step_tmo, ok_tmo = next_body_step_timeout_ms(eff_deadline, timeout_ms);
        guard ok_tmo else {
            resp.body.clear();
            return false;
        }
        let chunk_cap: u64 = 4096;
        let to_read_u64 = min(bytes_left, chunk_cap);
        guard to_read_u64 <= 0x7FFFFFFFFFFFFFFF else {
            resp.body.clear();
            return false;
        }
        let to_read = to_read_u64 as i64;
        guard to_read >= 0 && to_read <= raw_chunk.len else {
            resp.body.clear();
            return false;
        }
        let recvd = conn.transport.recv_slice(raw_chunk[..to_read], step_tmo);
        guard recvd > 0 && recvd <= to_read else {
            resp.body.clear();
            return false;
        }
        guard append_response_body_bounded(resp, raw_chunk[..recvd], eff_max) else { return false; }
        let recvd_u64 = recvd as u64;
        bytes_left = if bytes_left > recvd_u64 { bytes_left - recvd_u64 } else { 0 };
    }
    return true;
}

inline fn record_chunk_trailers(
    is_trailer_mode: bool,
    consumed:        i64,
    remaining:       const u8[:],
    trailer_buf:     u8[..4096]&,
) -> bool {
    guard is_trailer_mode && consumed > 0 else { return true; }
    guard consumed >= 0 && consumed <= remaining.len else { return false; }
    return trailer_buf.try_append(remaining[..consumed]);
}

// Defense(chunked-trailers-leftover): Fails closed on trailer buffer overflow (>4096B) or
// parse_chunked_trailers_with_out errors, preserving leftover bytes in conn.rx_buf; removing
// allows trailer smuggling.
fn feed_chunk_slice(
    dec:            http_internal::ChunkFsmDecoder&,
    buf:            const u8[:],
    resp:           http::Response&,
    trailer_buf:    u8[..4096]&,
    out_cursor:     i64&,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool, bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    var need_clear = true;
    defer if need_clear {
        resp.body.clear();
        resp.trailers.clear();
    };
    out_cursor = 0;
    for _ in buf.len {
        let cur = out_cursor;
        guard cur >= 0 && cur < buf.len else { break; }
        let is_tr = (dec.state & 0x1000000000000000) != 0;
        let remaining = buf[cur..];
        let st, consumed, chunk = http_internal::chunk_fsm_feed(dec, remaining);
        let tr_start = dec.last_trailer_start;
        if is_tr {
            guard record_chunk_trailers(true, consumed, remaining, trailer_buf) else { return true, false; }
        } else if tr_start >= 0 && tr_start < consumed && consumed <= remaining.len {
            let tr_slice = remaining[tr_start..consumed];
            guard record_chunk_trailers(true, tr_slice.len, tr_slice, trailer_buf) else { return true, false; }
        }
        out_cursor = cur + consumed;
        guard append_response_body_bounded(resp, chunk, eff_max) else { return true, false; }
        if st == http_internal::ChunkFsmStatus.Complete {
            if trailer_buf.len > 0 {
                var tr_cur: i64 = 0;
                let tr_err = http::parse_chunked_trailers_with_out(trailer_buf[..], tr_cur, resp.trailers);
                guard tr_err == http::ChunkedDecodeError.None else { return true, false; }
            }
            need_clear = false;
            return true, true;
        }
        if st == http_internal::ChunkFsmStatus.Error {
            return true, false;
        }
    }
    need_clear = false;
    return false, true;
}

fn pump_h1_chunked_body(
    conn:           net::PooledConnection&,
    dec:            http_internal::ChunkFsmDecoder&,
    leftover:       const u8[:],
    resp:           http::Response&,
    timeout_ms:     u32,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
    deadline_ns:    i64 = 0,
) -> bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    let eff_deadline = if deadline_ns > 0 { deadline_ns } else { calc_body_deadline_ns(timeout_ms) };
    var trailer_buf:  u8[..4096] = [];
    var consumed_cur: i64        = 0;
    if leftover.len > 0 {
        let done, ok = feed_chunk_slice(dec, leftover, resp, trailer_buf, consumed_cur, eff_max);
        if done {
            let rem_off = consumed_cur;
            if ok && rem_off < leftover.len &&
               !(rem_off >= 0 && conn.rx_buf.try_append(leftover[rem_off..])) {
                resp.body.clear();
                resp.trailers.clear();
                return false;
            }
            return ok;
        }
    }

    var wire_buf: u8[4096] = [0; 4096];
    loop {
        let step_tmo, ok_tmo = next_body_step_timeout_ms(eff_deadline, timeout_ms);
        guard ok_tmo else {
            resp.body.clear();
            resp.trailers.clear();
            return false;
        }
        let recvd = conn.transport.recv_slice(wire_buf[..], step_tmo);
        guard recvd > 0 && recvd <= wire_buf.len else {
            resp.body.clear();
            resp.trailers.clear();
            return false;
        }
        let done, ok = feed_chunk_slice(dec, wire_buf[..recvd], resp, trailer_buf, consumed_cur, eff_max);
        if done {
            let rem_off = consumed_cur;
            if ok && rem_off < recvd &&
               !(rem_off >= 0 && recvd <= wire_buf.len && conn.rx_buf.try_append(wire_buf[rem_off..recvd])) {
                resp.body.clear();
                resp.trailers.clear();
                return false;
            }
            return ok;
        }
    }
    resp.body.clear();
    resp.trailers.clear();
    return false;
}

// ---- 5. Top-Level Exchange Execution ----------------------------------------

// Sends an entire buffer across transport, retrying until complete or error.
//
// Example:
//   buf = "GET / HTTP/1.1\r\n\r\n"
//   returns: true
fn send_all(trans: net::Transport&, buf: const u8[:]) -> bool {
    var sent_total: i64 = 0;
    for _ in buf.len {
        guard sent_total >= 0 && sent_total < buf.len else { return true; }
        let sent = trans.send(buf[sent_total..]);
        guard sent > 0 else { return false; }
        sent_total += sent;
    }
    return sent_total >= buf.len;
}

fn send_h1_request(
    conn:    net::PooledConnection&,
    req:     const http::Request&,
    url_val: const url::Url&,
) -> bool {
    let has_te, te_ok = validate_h1_outbound_te(req.headers);
    guard te_ok else { return false; }
    var req_wire: u8[>..] = [];
    guard serialize_h1_request(req, url_val, req_wire) else { return false; }
    guard send_all(conn.transport, req_wire[..]) else { return false; }

    if has_te && !req.body_prechunked {
        var chunk_wire: u8[>..] = [];
        guard http::encode_chunked_payload(req.body[..], req.trailers, 4096, chunk_wire) else {
            return false;
        }
        return send_all(conn.transport, chunk_wire[..]);
    }
    if req.body.len > 0 {
        guard send_all(conn.transport, req.body[..]) else { return false; }
    }
    return true;
}

inline fn feed_h1_header_guard(
    guard_reader: net::HeaderReader&,
    rx_buf:       const u8[:],
    from_idx:     i64,
    hdr_end_idx:  i64,
    now_ns:       i64,
) -> bool {
    let inspect_end = if hdr_end_idx >= 0 { goose_core::add_sat_i64(hdr_end_idx, 4) } else { rx_buf.len };
    guard inspect_end > from_idx else { return true; }
    guard from_idx >= 0 && from_idx <= inspect_end && inspect_end <= rx_buf.len else { return false; }
    let fed = rx_buf[from_idx..inspect_end];
    return net::feed_header_bytes(guard_reader, fed, now_ns) == net::SlowlorisViolation.None;
}

fn read_response_headers_into<B>(conn: net::PooledConnection&, dst: B&, timeout_ms: u32) -> i64, bool {
    let start_ns = (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64;
    let hdr_timeout_ns = max(10000000000, (timeout_ms as i64) * 1000000);
    var guard_reader = net::new_header_reader(
        net::SlowlorisDefenseConfig { response_header_timeout_ns: hdr_timeout_ns, .. },
        start_ns,
    );
    var hdr_end_idx: i64 = goose_core::fast_find_crlfcrlf(dst[..]);
    guard feed_h1_header_guard(guard_reader, dst[..], 0, hdr_end_idx, start_ns) else {
        return 0, false;
    }

    var raw_recv: u8[4096] = [0; 4096];
    while hdr_end_idx < 0 {
        let prev_len = dst.len;
        let recvd = conn.transport.recv_slice(raw_recv[..], timeout_ms);
        guard recvd > 0 && recvd <= raw_recv.len else { return 0, false; }
        guard dst.try_append(raw_recv[..recvd]) else { return 0, false; }
        hdr_end_idx = goose_core::fast_find_crlfcrlf(dst[..]);
        let now_ns = (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64;
        guard feed_h1_header_guard(guard_reader, dst[..], prev_len, hdr_end_idx, now_ns) else {
            return 0, false;
        }
    }
    return hdr_end_idx, true;
}

fn read_response_headers(conn: net::PooledConnection&, timeout_ms: u32) -> i64, bool {
    return read_response_headers_into(conn, conn.rx_buf, timeout_ms);
}

fn pump_cl_body(
    conn:           net::PooledConnection&,
    resp:           http::Response&,
    leftover:       const u8[:],
    cl_str:         const u8[:],
    timeout_ms:     u32,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
    deadline_ns:    i64 = 0,
) -> bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    let cl_val, ok_cl = cl_str.parse_u64_dec();
    guard ok_cl && cl_val <= 0x7FFFFFFFFFFFFFFF else { return false; }
    guard cl_val <= eff_max else {
        resp.body_limit_exceeded = true;
        return false;
    }

    let init_bytes = min(leftover.len, cl_val as i64);
    guard init_bytes >= 0 && init_bytes <= leftover.len else { return false; }
    if init_bytes > 0 {
        resp.body.append(leftover[..init_bytes]);
    }
    if leftover.len > init_bytes {
        guard conn.rx_buf.try_append(leftover[init_bytes..]) else { return false; }
    }
    let init_u64 = init_bytes as u64;
    var remaining_cl = if cl_val > init_u64 { cl_val - init_u64 } else { 0 };
    return pump_h1_fixed_body(conn, remaining_cl, resp, timeout_ms, eff_max, deadline_ns);
}

// RFC 9112 Section 6.3: Message Body Length - 204 and 304 responses are always terminated by the
// first empty line after headers; if a non-HEAD 204/304 carries non-zero Content-Length or
// Transfer-Encoding, the connection MUST NOT be reused to prevent response smuggling.
fn has_rogue_empty_status_framing(method: const u8[:], status: i32, headers: const http::HeaderMap&) -> bool {
    guard !method.eq_ascii_fold("HEAD") && (status == 204 || status == 304) else { return false; }
    if http::has_header(headers, "Transfer-Encoding") {
        return true;
    }
    let cl = http::get_header(headers, "Content-Length").trim_lws();
    guard cl.len > 0 else { return false; }
    let cl_val, ok_cl = cl.parse_u64_dec();
    return !ok_cl || cl_val > 0;
}

fn has_rogue_empty_status_framing_spill(
    method:  const u8[:],
    status:  i32,
    headers: const http::HeaderMap&,
    arena:   const http::OverflowArena&,
) -> bool {
    guard !method.eq_ascii_fold("HEAD") && (status == 204 || status == 304) else { return false; }
    if http::has_header_spill(headers, arena, "Transfer-Encoding") {
        return true;
    }
    let cl = http::get_header_spill(headers, arena, "Content-Length").trim_lws();
    guard cl.len > 0 else { return false; }
    let cl_val, ok_cl = cl.parse_u64_dec();
    return !ok_cl || cl_val > 0;
}

fn headers_have_connection_token(headers: const http::HeaderMap&, token: const u8[:]) -> bool {
    for &hdr in headers.entries {
        if http::entry_name(headers, hdr).eq_ascii_fold("connection") {
            if http::header_has_token(http::entry_value(headers, hdr), token) {
                return true;
            }
        }
    }
    return false;
}

fn headers_have_connection_token_spill(
    headers: const http::HeaderMap&,
    token:   const u8[:],
    arena:   const http::OverflowArena&,
) -> bool {
    for &hdr in headers.entries {
        if http::entry_name_spill(headers, arena, hdr).eq_ascii_fold("connection") {
            if http::header_has_token(http::entry_value_spill(headers, arena, hdr), token) {
                return true;
            }
        }
    }
    for &hdr in arena.spill_entries {
        if http::entry_name_spill(headers, arena, hdr).eq_ascii_fold("connection") {
            if http::header_has_token(http::entry_value_spill(headers, arena, hdr), token) {
                return true;
            }
        }
    }
    return false;
}

fn append_te_header_value(raw_val: const u8[:], out_te: u8[..256]&) -> bool {
    let val = raw_val.trim_lws();
    guard val.len > 0 else { return false; }
    if out_te.len > 0 {
        guard out_te.try_append(", ") else { return false; }
    }
    return out_te.try_append(val);
}

fn collect_h1_response_te(headers: const http::HeaderMap&, out_te: u8[..256]&) -> bool {
    out_te.clear();
    var committed = false;
    defer if !committed { out_te.clear(); };
    for &hdr in headers.entries {
        if http::entry_name(headers, hdr).eq_ascii_fold("transfer-encoding") {
            guard append_te_header_value(http::entry_value(headers, hdr), out_te) else { return false; }
        }
    }
    committed = true;
    return out_te.len > 0;
}

fn collect_h1_response_te_spill(
    headers: const http::HeaderMap&,
    out_te:  u8[..256]&,
    arena:   const http::OverflowArena&,
) -> bool {
    out_te.clear();
    var committed = false;
    defer if !committed { out_te.clear(); };
    for &hdr in headers.entries {
        if http::entry_name_spill(headers, arena, hdr).eq_ascii_fold("transfer-encoding") {
            guard append_te_header_value(http::entry_value_spill(headers, arena, hdr), out_te) else {
                return false;
            }
        }
    }
    for &hdr in arena.spill_entries {
        if http::entry_name_spill(headers, arena, hdr).eq_ascii_fold("transfer-encoding") {
            guard append_te_header_value(http::entry_value_spill(headers, arena, hdr), out_te) else {
                return false;
            }
        }
    }
    committed = true;
    return out_te.len > 0;
}

// Classifies a non-empty Transfer-Encoding header (RFC 9112 Section 6.1 & Section 6.3):
// returns `0` on invalid syntax or duplicate `chunked`, `1` when `chunked` is the final coding,
// and `2` when `chunked` is not final (requires close-delimited EOF framing).
fn classify_h1_transfer_encoding(te: const u8[:]) -> i32 {
    let trimmed = te.trim_lws();
    guard trimmed.len > 0 && !goose_core::starts_with(trimmed, ",") && !goose_core::ends_with(trimmed, ",") else {
        return 0;
    }
    var rem = trimmed;
    var seen_chunked: bool = false;
    var last_chunked: bool = false;
    while rem.len > 0 {
        let head, tail, has_comma = rem.split_once_unquoted_byte(',');
        let piece = head.trim_lws();
        guard piece.len > 0 && http::is_valid_transfer_coding(piece) else { return 0; }
        let tok_raw, _, has_semi = piece.split_once_unquoted_byte(';');
        let tok = tok_raw.trim_lws();
        last_chunked = tok.eq_ascii_fold("chunked");
        if last_chunked {
            guard !has_semi && !seen_chunked else { return 0; }
            seen_chunked = true;
        }
        if !has_comma { break; }
        rem = tail;
    }
    return if last_chunked { 1 } else { 2 };
}

fn pump_eof_response_body(
    conn:           net::PooledConnection&,
    resp:           http::Response&,
    leftover:       const u8[:],
    timeout_ms:     u32,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
    deadline_ns:    i64 = 0,
) -> bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    let eff_deadline = if deadline_ns > 0 { deadline_ns } else { calc_body_deadline_ns(timeout_ms) };
    if leftover.len > 0 {
        guard (leftover.len as u64) <= eff_max else {
            resp.body_limit_exceeded = true;
            resp.body.clear();
            return false;
        }
        resp.body.append(leftover);
    }
    var raw_recv: u8[4096] = [0; 4096];
    loop {
        let step_tmo, ok_tmo = next_body_step_timeout_ms(eff_deadline, timeout_ms);
        guard ok_tmo else {
            resp.body.clear();
            return false;
        }
        let recvd = conn.transport.recv_slice(raw_recv[..], step_tmo);
        if recvd == 0 { return true; }
        guard recvd > 0 && recvd <= raw_recv.len else {
            resp.body.clear();
            return false;
        }
        guard append_response_body_bounded(resp, raw_recv[..recvd], eff_max) else { return false; }
    }
    resp.body.clear();
    return false;
}

struct H1ResponseFraming {
    resp_conn_close: bool = false,
    rogue_empty:     bool = false,
    has_te:          bool = false,
    te_ok:           bool = false,
    keep_alive:      bool = false,
    is_tunnel_open:  bool = false,
}

// Defense(h1-101-no-body): Ends HTTP/1.1 framing for 101/CONNECT-2xx, preserves tunnel bytes in
// conn.rx_buf, and disables keep-alive; removing hangs on EOF or leaks tunnel bytes into the
// pool.
fn pump_empty_or_upgrade_response(
    conn:     net::PooledConnection&,
    status:   i32,
    leftover: const u8[:],
    framing:  H1ResponseFraming,
) -> bool, bool {
    if status == 204 || status == 304 {
        let ok_ka = framing.keep_alive && !framing.rogue_empty;
        let appended = !ok_ka || leftover.len == 0 || conn.rx_buf.try_append(leftover);
        return true, ok_ka && appended;
    }
    // RFC 9110 §9.3.6 / §15.2.2: 101 Switching Protocols and CONNECT 2xx leave HTTP/1.1 framing.
    let eff_keep_alive = framing.keep_alive && !framing.is_tunnel_open;
    if (eff_keep_alive || framing.is_tunnel_open) && leftover.len > 0 {
        guard conn.rx_buf.try_append(leftover) else { return false, false; }
    }
    return true, eff_keep_alive;
}

fn pump_te_response_body(
    conn:             net::PooledConnection&,
    resp:             http::Response&,
    leftover:         const u8[:],
    te_combined:      const u8[:],
    timeout_ms:       u32,
    eff_max:          u64,
    body_deadline_ns: i64,
    keep_alive:       bool,
) -> bool, bool, bool {
    guard resp.protocol != "HTTP/1.0" else { return false, false, false; }
    let te_mode = classify_h1_transfer_encoding(te_combined);
    guard te_mode != 0 else { return false, false, false; }
    if te_mode == 1 {
        var dec = http_internal::new_chunk_fsm_decoder();
        let ok_chunk = pump_h1_chunked_body(
            conn, dec, leftover, resp, timeout_ms, eff_max, body_deadline_ns,
        );
        return ok_chunk, keep_alive, ok_chunk;
    }
    let ok_eof = pump_eof_response_body(conn, resp, leftover, timeout_ms, eff_max, body_deadline_ns);
    return ok_eof, false, false;
}

fn pump_response_body_resolved(
    conn:           net::PooledConnection&,
    req:            const http::Request&,
    resp:           http::Response&,
    leftover:       const u8[:],
    timeout_ms:     u32,
    max_body_bytes: u64,
    framing:        H1ResponseFraming,
    te_combined:    const u8[:],
    cl_str:         const u8[:],
) -> bool, bool, bool {
    let eff_max = resolve_max_body_bytes(max_body_bytes);
    let body_deadline_ns = calc_body_deadline_ns(timeout_ms);
    let is_conn_close = framing.resp_conn_close || headers_have_connection_token(req.headers, "close");
    let keep_alive = !is_conn_close && !resp.had_te_cl_conflict &&
        (resp.protocol == "HTTP/1.1" || resp.protocol == "h1");

    let is_upgrade = resp.status_code == rfc::STATUS_SWITCHING_PROTOCOLS;
    if is_upgrade {
        let req_upgrades = headers_have_connection_token(req.headers, "upgrade") &&
            req.headers.find_header("Upgrade").trim_lws().len > 0;
        guard req_upgrades else { return false, false, false; }
    }
    let is_connect_2xx = req.method[..].eq_ascii_fold("CONNECT") &&
        resp.status_code >= rfc::STATUS_OK && resp.status_code < 300;
    let is_tunnel_open = is_upgrade || is_connect_2xx;
    if req.method[..].eq_ascii_fold("HEAD") || is_tunnel_open || rfc::is_empty_body_status(resp.status_code) {
        var resolved_framing = framing;
        resolved_framing.keep_alive = keep_alive;
        resolved_framing.is_tunnel_open = is_tunnel_open;
        let ok_e, ka_e = pump_empty_or_upgrade_response(conn, resp.status_code, leftover, resolved_framing);
        return ok_e, ka_e, false;
    }
    if framing.has_te {
        guard framing.te_ok else { return false, false, false; }
        return pump_te_response_body(
            conn, resp, leftover, te_combined, timeout_ms, eff_max, body_deadline_ns, keep_alive,
        );
    }
    if cl_str.len > 0 {
        let ok_fixed = pump_cl_body(conn, resp, leftover, cl_str, timeout_ms, eff_max, body_deadline_ns);
        return ok_fixed, keep_alive, false;
    }
    let ok_eof = pump_eof_response_body(conn, resp, leftover, timeout_ms, eff_max, body_deadline_ns);
    return ok_eof, false, false;
}

fn copy_cl_header_token(cl_str: const u8[:], out: u8[..64]&) {
    if cl_str.len == 0 { return; }
    if !out.try_set(cl_str) {
        let _ = out.try_set("!");
    }
}

// Strips a decoded trailing `chunked` token from a combined Transfer-Encoding value,
// returning `(remaining, keep)` where `keep` is true if non-identity codings remain.
//
// Example:
//   te_combined = "gzip, chunked"
//   returns: "gzip", true
fn remaining_non_identity_te(te_combined: const u8[:]) -> const u8[:], bool {
    let head_te, _, has_comma = te_combined.rsplit_once_byte(',');
    let rem_te = head_te.trim_lws();
    return rem_te, has_comma && rem_te.len > 0 && !rem_te.eq_ascii_fold("identity");
}

fn strip_decoded_chunked_te(resp: http::Response&, te_combined: const u8[:], keep_alive: bool) -> bool, bool {
    // RFC 9112 Section 6.3: Message Body Length - only remove the decoded trailing chunked coding.
    let rem_te, keep_te = remaining_non_identity_te(te_combined);
    if !keep_te {
        http::remove_header_by_name(resp.headers, "transfer-encoding");
        resp.presence_mask = resp.presence_mask & (~http::RES_PRESENCE_TRANSFER_ENCODING);
        return true, keep_alive;
    }
    guard http::set_or_replace(resp.headers, "Transfer-Encoding", rem_te) else {
        resp.body.clear();
        resp.trailers.clear();
        return false, false;
    }
    return true, keep_alive;
}

fn strip_decoded_chunked_te_spill(
    resp:        http::Response&,
    arena:       http::OverflowArena&,
    te_combined: const u8[:],
    keep_alive:  bool,
) -> bool, bool {
    let rem_te, keep_te = remaining_non_identity_te(te_combined);
    if !keep_te {
        let _ = http::remove_header_spill(resp.headers, arena, "transfer-encoding");
        resp.presence_mask = resp.presence_mask & (~http::RES_PRESENCE_TRANSFER_ENCODING);
        return true, keep_alive;
    }
    guard http::set_or_replace_spill(resp.headers, arena, "Transfer-Encoding", rem_te) else {
        resp.body.clear();
        resp.trailers.clear();
        return false, false;
    }
    return true, keep_alive;
}

fn pump_response_body(
    conn:           net::PooledConnection&,
    req:            const http::Request&,
    resp:           http::Response&,
    leftover:       const u8[:],
    timeout_ms:     u32,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool, bool {
    let has_te = http::has_header(resp.headers, "Transfer-Encoding");
    var te_combined: u8[..256] = [];
    let framing = H1ResponseFraming {
        resp_conn_close: headers_have_connection_token(resp.headers, "close"),
        rogue_empty:     has_rogue_empty_status_framing(req.method[..], resp.status_code, resp.headers),
        has_te:          has_te,
        te_ok:           if has_te { collect_h1_response_te(resp.headers, te_combined) } else { false },
        ..
    };
    var cl_buf: u8[..64] = [];
    copy_cl_header_token(http::header(resp, "Content-Length"), cl_buf);
    let ok_b, ka, strip_te = pump_response_body_resolved(
        conn, req, resp, leftover, timeout_ms, max_body_bytes, framing, te_combined[..], cl_buf[..],
    );
    if strip_te {
        return strip_decoded_chunked_te(resp, te_combined[..], ka);
    }
    return ok_b, ka;
}

fn pump_response_body_spill(
    conn:           net::PooledConnection&,
    req:            const http::Request&,
    resp:           http::Response&,
    leftover:       const u8[:],
    timeout_ms:     u32,
    max_body_bytes: u64,
    arena:          http::OverflowArena&,
) -> bool, bool {
    let has_te = http::has_header_spill(resp.headers, arena, "Transfer-Encoding");
    var te_combined: u8[..256] = [];
    let framing = H1ResponseFraming {
        resp_conn_close: headers_have_connection_token_spill(resp.headers, "close", arena),
        rogue_empty:     has_rogue_empty_status_framing_spill(req.method[..], resp.status_code, resp.headers, arena),
        has_te:          has_te,
        te_ok:           if has_te { collect_h1_response_te_spill(resp.headers, te_combined, arena) } else { false },
        ..
    };
    var cl_buf: u8[..64] = [];
    copy_cl_header_token(http::header_spill(resp, arena, "Content-Length"), cl_buf);
    let ok_b, ka, strip_te = pump_response_body_resolved(
        conn, req, resp, leftover, timeout_ms, max_body_bytes, framing, te_combined[..], cl_buf[..],
    );
    if strip_te {
        return strip_decoded_chunked_te_spill(resp, arena, te_combined[..], ka);
    }
    return ok_b, ka;
}

fn collect_early_hints_entries(
    entries:   const http::HeaderEntry[:],
    raw_buf:   const u8[:],
    spill_raw: const u8[:],
    out_hints: http::EarlyHintsResponse&,
) {
    var tmp_links: http::EarlyHintLink[..8] = [];
    for &e in entries {
        let name = http::resolve_entry_name_buf(raw_buf, spill_raw, e);
        guard name.eq_ascii_fold("link") else { continue; }
        let val = http::resolve_entry_value_buf(raw_buf, spill_raw, e);
        tmp_links.clear();
        if http::parse_link_header(val, tmp_links) {
            for &lk in tmp_links {
                guard out_hints.links.try_push(lk) else { break; }
                out_hints.is_valid = true;
            }
        }
    }
}

fn collect_early_hints_from_response(
    resp:      const http::Response&,
    spill_ent: const http::HeaderEntry[:],
    spill_raw: const u8[:],
    out_hints: http::EarlyHintsResponse&,
) {
    guard resp.status_code == rfc::STATUS_EARLY_HINTS else { return; }
    collect_early_hints_entries(resp.headers.entries[..], resp.headers.raw_buf[..], spill_raw, out_hints);
    if spill_ent.len > 0 {
        collect_early_hints_entries(spill_ent, resp.headers.raw_buf[..], spill_raw, out_hints);
    }
}

// Executes an end-to-end HTTP/1.1 exchange over a pooled connection with zero heap allocation.
// Defense(h1-1xx-cap): Bounds consecutive interim 1xx responses to 5 (6 iterations) and forbids
// TE/CL on 1xx; removing allows endless 1xx streams to hang clients or desync framing.
fn execute_h1_exchange(
    conn:           net::PooledConnection&,
    req:            const http::Request&,
    url_val:        const url::Url&,
    resp:           http::Response&,
    timeout_ms:     u32 = 5000,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool, bool {
    http::reset_response(resp);
    guard send_h1_request(conn, req, url_val) else { return false, false; }

    var hdr_buf: u8[..16384] = [];
    if conn.rx_buf.len > 0 {
        guard hdr_buf.try_append(conn.rx_buf[..]) else { return false, false; }
        conn.rx_buf.clear();
    }

    for interim_step in 6 {
        let hdr_end_idx, ok_hdr = read_response_headers_into(conn, hdr_buf, timeout_ms);
        guard ok_hdr && hdr_end_idx >= 0 && hdr_end_idx <= hdr_buf.len else { return false, false; }

        guard parse_response_headers(hdr_buf[..hdr_end_idx], resp) else { return false, false; }
        let leftover_start = hdr_end_idx + 4;

        // RFC 9112 §6.3 / RFC 9110 §15.2: 1xx informational responses (except 101 Switching Protocols)
        // must be consumed while continuing to wait for final response (max 5 interim responses).
        let is_interim = resp.status_code >= rfc::STATUS_CONTINUE &&
            resp.status_code < rfc::STATUS_OK &&
            resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS;
        if !is_interim {
            guard leftover_start >= 0 && leftover_start <= hdr_buf.len else { return false, false; }
            return pump_response_body(conn, req, resp, hdr_buf[leftover_start..], timeout_ms, max_body_bytes);
        }
        guard !resp.had_te_cl_conflict &&
            !http::has_header(resp.headers, "Transfer-Encoding") &&
            !http::has_header(resp.headers, "Content-Length") else {
            return false, false;
        }
        collect_early_hints_from_response(
            resp, resp.headers.entries[..0], "", resp.early_hints,
        );
        hdr_buf.compact_wire_buffer(leftover_start);
    }
    return false, false;
}

// Executes an HTTP/1.1 exchange supporting up to 64 KB response headers by spilling
// oversized header blocks into caller-owned `arena`.
fn execute_h1_exchange_spill(
    conn:           net::PooledConnection&,
    req:            const http::Request&,
    url_val:        const url::Url&,
    resp:           http::Response&,
    arena:          http::OverflowArena&,
    timeout_ms:     u32 = 5000,
    max_body_bytes: u64 = DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool, bool {
    http::reset_response(resp);
    http::reset_overflow_arena(arena);
    guard send_h1_request(conn, req, url_val) else { return false, false; }

    var hdr_buf: u8[..65536] = [];
    if conn.rx_buf.len > 0 {
        guard hdr_buf.try_append(conn.rx_buf[..]) else { return false, false; }
        conn.rx_buf.clear();
    }

    for interim_step in 6 {
        let hdr_end_idx, ok_hdr = read_response_headers_into(conn, hdr_buf, timeout_ms);
        guard ok_hdr && hdr_end_idx >= 0 && hdr_end_idx <= hdr_buf.len else { return false, false; }

        guard parse_response_headers_spill(hdr_buf[..hdr_end_idx], resp, arena) else { return false, false; }
        let leftover_start = hdr_end_idx + 4;

        let is_interim = resp.status_code >= rfc::STATUS_CONTINUE &&
            resp.status_code < rfc::STATUS_OK &&
            resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS;
        if !is_interim {
            guard leftover_start >= 0 && leftover_start <= hdr_buf.len else { return false, false; }
            return pump_response_body_spill(
                conn, req, resp, hdr_buf[leftover_start..], timeout_ms, max_body_bytes, arena,
            );
        }
        guard !resp.had_te_cl_conflict &&
            !http::has_header_spill(resp.headers, arena, "Transfer-Encoding") &&
            !http::has_header_spill(resp.headers, arena, "Content-Length") else {
            return false, false;
        }
        collect_early_hints_from_response(
            resp, arena.spill_entries[..], arena.spill_raw[..], resp.early_hints,
        );
        hdr_buf.compact_wire_buffer(leftover_start);
    }
    return false, false;
}

// ---- 6. 4-Phase Timeouts & Keep-Alive Header Synchronization ---------------

struct ExchangeTimeouts {
    connect_timeout_ms:             u32 = 10000,
    headers_timeout_ms:             u32 = 30000,
    body_chunk_timeout_ms:          u32 = 30000,
    keep_alive_default_ns:          i64 = 4000000000,
    keep_alive_max_ns:              i64 = 600000000000,
    keep_alive_threshold_margin_ns: i64 = 1000000000,
}

struct KeepAliveHints {
    has_timeout:  bool = false,
    timeout_sec:  u64  = 0,
    has_max_reqs: bool = false,
    max_reqs:     u64  = 0,
}

// Parses `Keep-Alive` header parameters `timeout=<delta-seconds>` and `max=<uint>`.
// Ignores unknown extension parameters and quoted values safely without allocation.
//
// Example:
//   raw = "timeout=5, max=100"
//   returns: KeepAliveHints { has_timeout: true, timeout_sec: 5, has_max_reqs: true, max_reqs: 100 }
fn parse_keep_alive_header(raw: const u8[:]) -> KeepAliveHints {
    var hints = KeepAliveHints { .. };
    var rem = raw.trim_lws();
    while rem.len > 0 {
        let param, rest, has_comma = rem.split_once_unquoted_byte(',');
        rem = if has_comma { rest.trim_lws() } else { "" };
        let clean_param = param.trim_lws();
        guard clean_param.len > 0 else { continue; }

        let k_raw, v_raw, has_eq = clean_param.split_once_byte('=');
        guard has_eq else { continue; }
        let key = k_raw.trim_lws();
        let val = v_raw.trim_lws().trim_byte('"');
        if key.eq_ascii_fold("timeout") {
            let secs, ok_s = val.parse_u64_dec();
            if ok_s {
                hints.has_timeout = true;
                hints.timeout_sec = secs;
            }
        } else if key.eq_ascii_fold("max") {
            let max_v, ok_m = val.parse_u64_dec();
            if ok_m {
                hints.has_max_reqs = true;
                hints.max_reqs = max_v;
            }
        }
    }
    return hints;
}

// Computes the effective per-connection idle timeout in nanoseconds and whether the socket
// can be kept alive after applying `keep_alive_threshold_margin_ns` and `max_reqs`.
//
// Example:
//   hints = { has_timeout: true, timeout_sec: 5, has_max_reqs: true, max_reqs: 100 }, use_count = 1
//   cfg = ExchangeTimeouts { keep_alive_threshold_margin_ns: 1000000000, .. }
//   returns: 4000000000, true
fn resolve_peer_keep_alive_budget(
    hints:     const KeepAliveHints&,
    use_count: i64,
    cfg:       const ExchangeTimeouts&,
) -> i64, bool {
    if hints.has_max_reqs {
        if hints.max_reqs == 0 || (use_count >= 0 && (use_count as u64) >= hints.max_reqs) {
            return 0, false;
        }
    }
    if !hints.has_timeout {
        let def_ns = min(max(cfg.keep_alive_default_ns, 0), max(cfg.keep_alive_max_ns, 0));
        return def_ns, def_ns > 0;
    }
    let raw_ns_u64 = goose_core::mul_sat_u64(hints.timeout_sec, 1000000000);
    let clamped_u64 = min(raw_ns_u64, 9223372036854775807);
    let adjusted_ns = goose_core::sub_sat_i64(clamped_u64 as i64, max(cfg.keep_alive_threshold_margin_ns, 0));
    guard adjusted_ns > 0 else { return 0, false; }
    let capped_ns = min(adjusted_ns, max(cfg.keep_alive_max_ns, 0));
    return capped_ns, capped_ns > 0;
}

// Computes remaining header read budget in milliseconds from a monotonic deadline,
// preventing 1-byte Slowloris server drips from extending `headers_timeout_ms`.
fn remaining_deadline_ms(deadline_mono_ns: i64, now_mono_ns: i64) -> u32, bool {
    guard deadline_mono_ns > now_mono_ns else { return 0, false; }
    let diff_ns = goose_core::sub_sat_i64(deadline_mono_ns, now_mono_ns) as u64;
    let rounded_ns = goose_core::add_sat_u64(diff_ns, 999999);
    let _, hi = goose_core::mul_wide_u64(rounded_ns >> 6, 9671406556917033398);
    let ms_u64 = hi >> 13;
    let clamped = min(max(ms_u64, 1), 4294967295);
    return clamped as u32, true;
}

// ---- 7. Zero-Copy Streaming Sink & Bounded Body Drain ----------------------

// Backpressure/cancellation verdict returned by streaming body sinks (on_headers and on_data).
enum StreamSinkVerdict {
    // Accept the headers or chunk and continue pumping the HTTP/1.1 response body.
    Continue,
    // Stop immediately (e.g. max_response_bytes exceeded) so stream_h1_fixed_body returns false.
    AbortExchange,
}

struct ResponseHead {
    status_code: i32             = 0,
    protocol:    u8[..16]        = "HTTP/1.1",
    headers:     http::HeaderMap = http::HeaderMap { .. },
}

// Built-in sink adapter that appends into `Response` while enforcing an optional `max_response_bytes` cap.
struct BufferedBodySink {
    resp:               http::Response&,
    max_response_bytes: u64 = 0,
}

fn on_headers(sink: BufferedBodySink&, head: const ResponseHead&) -> StreamSinkVerdict {
    sink.resp.status_code = head.status_code;
    let _ = sink.resp.protocol.try_set(head.protocol[..]);
    sink.resp.headers = head.headers;
    if sink.max_response_bytes > 0 {
        let cl_str = http::get_header(head.headers, "Content-Length").trim_lws();
        if cl_str.len > 0 {
            let cl_val, ok_cl = cl_str.parse_u64_dec();
            if !ok_cl || cl_val > sink.max_response_bytes {
                return StreamSinkVerdict.AbortExchange;
            }
        }
    }
    return StreamSinkVerdict.Continue;
}

fn on_data(sink: BufferedBodySink&, chunk: const u8[:]) -> StreamSinkVerdict {
    if sink.max_response_bytes > 0 {
        let next_len = goose_core::add_sat_u64(sink.resp.body.len as u64, chunk.len as u64);
        guard next_len <= sink.max_response_bytes else {
            return StreamSinkVerdict.AbortExchange;
        }
    }
    sink.resp.body.append(chunk);
    return StreamSinkVerdict.Continue;
}

fn on_complete(sink: BufferedBodySink&, trailers: const http::HeaderMap&) {
    http::copy_headers(trailers, sink.resp.trailers);
}

// Pumps an exact `Content-Length` body directly into `sink.on_data(chunk)` using a 4 KB stack array.
fn stream_h1_fixed_body<Sink>(
    conn:           net::PooledConnection&,
    content_length: u64,
    leftover:       const u8[:],
    body_timeout:   u32,
    sink:           Sink&,
) -> bool {
    let init_len = min(leftover.len as u64, content_length) as i64;
    if init_len > 0 {
        guard sink.on_data(leftover[..init_len]) == StreamSinkVerdict.Continue else { return false; }
    }
    if leftover.len > init_len {
        guard conn.rx_buf.try_append(leftover[init_len..]) else { return false; }
    }
    var remaining = goose_core::sub_sat_u64(content_length, init_len as u64);
    var raw_chunk: u8[4096] = [0; 4096];
    while remaining > 0 {
        let to_read = min(remaining, 4096) as i64;
        let recvd = conn.transport.recv_slice(raw_chunk[..to_read], body_timeout);
        guard recvd > 0 && recvd <= to_read else { return false; }
        guard sink.on_data(raw_chunk[..recvd]) == StreamSinkVerdict.Continue else { return false; }
        remaining -= recvd as u64;
    }
    var empty_trailers = http::HeaderMap { .. };
    sink.on_complete(empty_trailers);
    return true;
}

// Drains and discards at most `max_drain_bytes` of a fixed-length unread HTTP/1.1 body
// so redirect hops and auth challenges can recycle the keep-alive socket instead of closing it.
fn drain_h1_fixed_body_bounded(
    conn:            net::PooledConnection&,
    content_length:  u64,
    leftover_len:    u64,
    max_drain_bytes: u64,
    timeout_ms:      u32,
) -> bool {
    guard content_length <= max_drain_bytes else { return false; }
    var remaining = goose_core::sub_sat_u64(content_length, leftover_len);
    var scratch: u8[4096] = [0; 4096];
    while remaining > 0 {
        let step = min(remaining, 4096) as i64;
        let recvd = conn.transport.recv_slice(scratch[..step], timeout_ms);
        guard recvd > 0 && recvd <= step else { return false; }
        remaining -= recvd as u64;
    }
    return true;
}
