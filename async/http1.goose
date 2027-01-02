// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Stackless HTTP/1.1 keep-alive server, client, and timer coroutines over sans-IO codecs.
namespace wing_async;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import wing from "..";
import .protocol;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

const MAX_H1_CLIENT_HDR_BYTES:     i64 = 8192;
const MAX_H1_CLIENT_INTERIM_COUNT: i64 = 8;

// Incremental framing outcome for one buffered HTTP/1.1 client response.
enum H1ClientRespStatus {
    Incomplete,
    Complete,
    Malformed,
}

// Parsed outcome returned by `try_consume_h1_client_response`.
struct H1ClientRespOutcome {
    status:      H1ClientRespStatus = H1ClientRespStatus.Incomplete,
    ok_200:      bool               = false,
    close_after: bool               = false,
}

// Checks whether an HTTP/1.x request requires closing the connection (RFC 9112 Section 9.6).
fn request_wants_close(req: const http::Request&) -> bool {
    if req.method[..] == "CONNECT" || http::is_token_in_connection_header_map(req.headers, "close") {
        return true;
    }
    if req.is_http10 {
        return !http::is_token_in_connection_header_map(req.headers, "keep-alive");
    }
    return false;
}

// Parses one buffered request from `rx_data` and serializes an HTTP/1.1 reply into `tx_out`.
// Returns `(status, consumed_rx_bytes, close_after)`.
fn step_h1_server_exchange<B>(rx_data: const u8[:], tx_out: B&) -> server::H1WireParseStatus, i64, bool {
    var req = http::Request { .. };
    let st, consumed = server::parse_http1_wire_request_with_limits(rx_data, req, 8192, 8192);
    if st == server::H1WireParseStatus.Incomplete {
        return st, 0, false;
    }
    var empty_hdrs = http::HeaderMap { .. };
    if st != server::H1WireParseStatus.Ok {
        let err_code: u16 = if st == server::H1WireParseStatus.HeadersTooLarge {
            HTTP_STATUS_TOO_BIG
        } else if st == server::H1WireParseStatus.ContentTooLarge {
            HTTP_STATUS_BODY_BIG
        } else {
            HTTP_STATUS_BAD_REQ
        };
        empty_hdrs.set_header("Connection", "close");
        let _ = wire::encode_h1_response(err_code, "", "goose-wing", empty_hdrs, "", false, tx_out);
        return st, rx_data.len, true;
    }

    let close_after = request_wants_close(req);
    let conn_val: const u8[:] = if close_after { "close" } else { "keep-alive" };
    empty_hdrs.set_header("Content-Type", "text/plain");
    empty_hdrs.set_header("Connection", conn_val);
    var body_buf: u8[..256] = [];
    let ok_body = body_buf.try_append(req.method[..]) &&
        body_buf.try_append(" ") &&
        body_buf.try_append(req.url[..]);
    if !ok_body {
        empty_hdrs.set_header("Connection", "close");
        let _ = wire::encode_h1_response(
            HTTP_STATUS_BAD_REQ,
            "",
            "goose-wing",
            empty_hdrs,
            "bad target",
            false,
            tx_out,
        );
        return st, consumed, true;
    }
    let is_head = req.method[..].eq_ascii_fold("HEAD");
    let _ = wire::encode_h1_response(HTTP_STATUS_OK, "OK", "goose-wing", empty_hdrs, body_buf[..], is_head, tx_out);
    return st, consumed, close_after;
}

// Processes already-buffered ingress in `c.rx` once without suspending.
// Returns `(has_reply, close_after)`.
fn try_process_h1_ingress(c: AsyncConn&<u32 in g_async_conns.items>) -> bool, bool {
    let rx_b = take(c.rx);
    guard rx_b else { return false, false; }
    var st = server::H1WireParseStatus.Incomplete;
    var consumed: i64 = 0;
    var close_after = false;
    var has_reply = false;
    if rx_b.data.len > 0 {
        let tx_b = take(c.tx);
        if tx_b {
            tx_b.data.clear();
            let step_st, step_cons, step_close = step_h1_server_exchange(rx_b.data[..], tx_b.data);
            st = step_st;
            consumed = step_cons;
            close_after = step_close;
            has_reply = tx_b.data.len > 0;
            let prev_tx = replace(c.tx, tx_b);
            if prev_tx {
                g_async_bufs.release(prev_tx);
            }
        }
        if st == server::H1WireParseStatus.Ok && consumed > 0 && consumed <= rx_b.data.len {
            rx_b.data.compact_wire_buffer(consumed);
        } else if st != server::H1WireParseStatus.Incomplete {
            rx_b.data.clear();
        }
    }
    let prev_rx = replace(c.rx, rx_b);
    if prev_rx {
        g_async_bufs.release(prev_rx);
    }
    return has_reply, close_after;
}

// Reports whether `c.rx` currently holds unconsumed wire bytes.
fn has_buffered_rx_bytes(c: AsyncConn&<u32 in g_async_conns.items>) -> bool {
    let rx_b .= c.rx;
    guard rx_b else { return false; }
    return rx_b.data.len > 0;
}

// Encodes one HTTP/1.1 request into `c.tx` before flushing.
fn prepare_h1_client_request(
    c:          AsyncConn&<u32 in g_async_conns.items>,
    target:     const u8[:],
    keep_alive: bool,
) -> bool {
    let tx_b = take(c.tx);
    guard tx_b else { return false; }
    tx_b.data.clear();
    var hdrs = http::HeaderMap { .. };
    let conn_val: const u8[:] = if keep_alive { "keep-alive" } else { "close" };
    hdrs.set_header("Connection", conn_val);
    let ok = wire::encode_h1_request(
        "GET",
        target,
        "localhost",
        hdrs,
        "",
        wire::H1HeaderFilterMode.PreserveAll,
        tx_b.data,
    );
    let prev_tx = replace(c.tx, tx_b);
    if prev_tx {
        g_async_bufs.release(prev_tx);
    }
    return ok;
}

// Classifies an incomplete HTTP/1.1 response prefix without `\r\n\r\n` yet as Incomplete or Malformed.
fn classify_h1_resp_prefix(wire: const u8[:], eof_seen: bool) -> H1ClientRespStatus {
    if wire.len > MAX_H1_CLIENT_HDR_BYTES || eof_seen {
        return H1ClientRespStatus.Malformed;
    }
    if wire.len >= 7 && wire[..7] != "HTTP/1." {
        return H1ClientRespStatus.Malformed;
    }
    let nl = wire.index_of_byte('\n');
    if nl >= 0 {
        guard nl > 0 && nl < wire.len && wire[nl - 1] == '\r' else {
            return H1ClientRespStatus.Malformed;
        }
        var probe_res = http::Response { .. };
        guard server_internal::parse_http1_wire_status_line(wire[..nl - 1], probe_res) else {
            return H1ClientRespStatus.Malformed;
        }
    }
    return H1ClientRespStatus.Incomplete;
}

// Parses response body framing after a complete HTTP/1.x status line and header block.
// Returns `(status, total_bytes_consumed)`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", header_end_idx = 38, eof_seen = false
//   returns: H1ClientRespStatus.Complete, 40
fn parse_h1_client_response_body(
    wire:           const u8[:],
    header_end_idx: i64,
    eof_seen:       bool,
    framing:        server_internal::ResponseFramingInfo,
    out_res:        http::Response&,
) -> H1ClientRespStatus, i64 {
    let is_interim = out_res.status_code >= rfc::STATUS_CONTINUE &&
        out_res.status_code < rfc::STATUS_OK &&
        out_res.status_code != rfc::STATUS_SWITCHING_PROTOCOLS;
    if is_interim {
        guard !framing.has_te && !framing.has_cl else { return H1ClientRespStatus.Malformed, 0; }
        return H1ClientRespStatus.Complete, header_end_idx;
    }
    guard !(framing.has_te && framing.has_cl) else { return H1ClientRespStatus.Malformed, 0; }
    if out_res.status_code == rfc::STATUS_NO_CONTENT {
        guard !framing.has_te && !framing.has_cl else { return H1ClientRespStatus.Malformed, 0; }
    }
    if framing.has_te {
        guard out_res.protocol[..] == "HTTP/1.1" &&
              server_internal::validate_decodeable_chunked_te(framing.te_buf[..]) else {
            return H1ClientRespStatus.Malformed, 0;
        }
        if rfc::is_empty_body_status(out_res.status_code) {
            return H1ClientRespStatus.Complete, header_end_idx;
        }
        let dec_err, chunked_consumed = http::decode_chunked_body_with_trailers(
            wire[header_end_idx..], out_res.body, out_res.trailers,
        );
        if dec_err == http::ChunkedDecodeError.None {
            return H1ClientRespStatus.Complete, goose_core::add_sat_i64(header_end_idx, chunked_consumed);
        }
        let is_eof_chunk = dec_err == http::ChunkedDecodeError.EmptyInput ||
            dec_err == http::ChunkedDecodeError.UnexpectedEof;
        if !eof_seen && is_eof_chunk {
            return H1ClientRespStatus.Incomplete, 0;
        }
        return H1ClientRespStatus.Malformed, 0;
    }
    if rfc::is_empty_body_status(out_res.status_code) {
        return H1ClientRespStatus.Complete, header_end_idx;
    }
    if framing.has_cl {
        let body_end = goose_core::add_sat_i64(header_end_idx, framing.cl_len);
        guard framing.cl_len >= 0 && body_end >= header_end_idx && body_end <= ASYNC_BUF_CAP else {
            return H1ClientRespStatus.Malformed, 0;
        }
        if body_end > wire.len {
            let st_wait = if eof_seen {
                H1ClientRespStatus.Malformed
            } else {
                H1ClientRespStatus.Incomplete
            };
            return st_wait, 0;
        }
        if framing.cl_len > 0 {
            out_res.body.append(wire[header_end_idx..body_end]);
        }
        return H1ClientRespStatus.Complete, body_end;
    }
    guard eof_seen else { return H1ClientRespStatus.Incomplete, 0; }
    if wire.len > header_end_idx {
        out_res.body.append(wire[header_end_idx..]);
    }
    return H1ClientRespStatus.Complete, wire.len;
}

// Parses one buffered HTTP/1.1 response (1xx head or final response) from `wire` with `eof_seen`.
// Returns `(status, total_bytes_consumed)` and resets `out_res` unless `status == Complete`.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", eof_seen = false
//   returns: H1ClientRespStatus.Complete, 40
fn parse_h1_client_response_once(
    wire:     const u8[:],
    eof_seen: bool,
    out_res:  http::Response&,
) -> H1ClientRespStatus, i64 {
    guard wire.len > 0 else { return H1ClientRespStatus.Incomplete, 0; }
    let hdr_end = goose_core::fast_find_crlfcrlf(wire);
    if hdr_end < 0 {
        return classify_h1_resp_prefix(wire, eof_seen), 0;
    }
    let header_end_idx = goose_core::add_sat_i64(hdr_end, 4);
    guard header_end_idx >= 4 && header_end_idx <= MAX_H1_CLIENT_HDR_BYTES &&
          header_end_idx <= wire.len else {
        return H1ClientRespStatus.Malformed, 0;
    }
    let header_bytes = wire[..header_end_idx];
    let line_end = goose_core::find_crlf(header_bytes);
    let rest_start = goose_core::add_sat_i64(line_end, 2);
    guard line_end > 0 && line_end <= header_bytes.len &&
          rest_start >= 2 && rest_start <= header_bytes.len else {
        return H1ClientRespStatus.Malformed, 0;
    }
    var committed = false;
    defer if !committed {
        server_internal::clear_parsed_wire_response(out_res);
    };
    guard server_internal::parse_http1_wire_status_line(header_bytes[..line_end], out_res) else {
        return H1ClientRespStatus.Malformed, 0;
    }
    guard server_internal::parse_http1_response_headers_block(
        header_bytes[rest_start..], out_res, rest_start,
    ) else {
        return H1ClientRespStatus.Malformed, 0;
    }
    out_res.trailers.clear();
    out_res.body.clear();
    let framing, ok_frame = server_internal::inspect_response_framing_headers(out_res.headers);
    guard ok_frame else { return H1ClientRespStatus.Malformed, 0; }

    let body_st, total_consumed = parse_h1_client_response_body(
        wire, header_end_idx, eof_seen, framing, out_res,
    );
    if body_st == H1ClientRespStatus.Complete {
        committed = true;
    }
    return body_st, total_consumed;
}

inline fn h1_status_is_interim(status: i32) -> bool {
    return status >= rfc::STATUS_CONTINUE &&
        status < rfc::STATUS_OK &&
        status != rfc::STATUS_SWITCHING_PROTOCOLS;
}

inline fn h1_client_outcome_from_response(
    res:      const http::Response&,
    eof_seen: bool,
) -> H1ClientRespOutcome {
    let has_close = http::is_token_in_connection_header_map(res.headers, "close");
    let h10_no_ka = res.protocol[..] == "HTTP/1.0" &&
        !http::is_token_in_connection_header_map(res.headers, "keep-alive");
    return H1ClientRespOutcome {
        status:      H1ClientRespStatus.Complete,
        ok_200:      res.status_code == HTTP_STATUS_OK,
        close_after: eof_seen || has_close || h10_no_ka || res.status_code == rfc::STATUS_SWITCHING_PROTOCOLS,
    };
}

// Consumes any leading interim `1xx` heads and one final HTTP/1.1 response from `c.rx`.
// Distinguishes `Incomplete`, `Complete`, and `Malformed` without stalling on malformed bytes.
fn try_consume_h1_client_response(
    c:             AsyncConn&<u32 in g_async_conns.items>,
    interim_count: i64&,
) -> H1ClientRespOutcome {
    let rx_b = take(c.rx);
    guard rx_b else { return H1ClientRespOutcome { status: H1ClientRespStatus.Malformed, .. }; }
    var out = H1ClientRespOutcome { status: H1ClientRespStatus.Malformed, .. };
    let eof_seen = c.eof;
    for _ in MAX_H1_CLIENT_INTERIM_COUNT + 1 {
        if rx_b.data.len == 0 {
            out.status = H1ClientRespStatus.Incomplete;
            break;
        }
        var res = http::Response { .. };
        let st, consumed = parse_h1_client_response_once(rx_b.data[..], eof_seen, res);
        if st != H1ClientRespStatus.Complete {
            out.status = st;
            break;
        }
        guard consumed > 0 && consumed <= rx_b.data.len else {
            out.status = H1ClientRespStatus.Malformed;
            break;
        }
        rx_b.data.compact_wire_buffer(consumed);
        if h1_status_is_interim(res.status_code) {
            interim_count = goose_core::add_sat_i64(interim_count, 1);
            guard interim_count <= MAX_H1_CLIENT_INTERIM_COUNT else {
                out.status = H1ClientRespStatus.Malformed;
                break;
            }
            continue;
        }
        out = h1_client_outcome_from_response(res, eof_seen);
        break;
    }
    if out.status == H1ClientRespStatus.Malformed {
        rx_b.data.clear();
    }
    let prev_rx = replace(c.rx, rx_b);
    if prev_rx {
        g_async_bufs.release(prev_rx);
    }
    return out;
}

// Serves keep-alive HTTP/1.1 requests straight-line on `c`, returning total served count.
coro fn serve_http1(c: AsyncConn&<u32 in g_async_conns.items>) -> i64 yield Wait resume Event {
    var batch: i64 = 0;
    loop {
        let has_reply, close_after = try_process_h1_ingress(c);
        if has_reply {
            c.requests_served = goose_core::add_sat_i64(c.requests_served, 1);
            batch = goose_core::add_sat_i64(batch, 1);
            guard flush_tx(c) else { return c.requests_served; }
            if close_after {
                return c.requests_served;
            }
            if batch >= COOP_YIELD_BUDGET {
                batch = 0;
                guard yield_now() else { return c.requests_served; }
            }
            if has_buffered_rx_bytes(c) {
                continue;
            }
        } else if close_after {
            return c.requests_served;
        }
        guard wait_rx(c) else { return c.requests_served; }
    }
    return c.requests_served;
}

// Drives `count` sequential keep-alive HTTP/1.1 requests on `c`, returning verified 200 OK count.
coro fn client_http1_requests(
    c:     AsyncConn&<u32 in g_async_conns.items>,
    count: i64,
) -> i64 yield Wait resume Event {
    var verified: i64 = 0;
    guard wait_connected(c) else { return verified; }
    let last_req = goose_core::sub_sat_i64(count, 1);
    for req_idx in count {
        let keep_alive = req_idx < last_req;
        guard prepare_h1_client_request(c, "/ping", keep_alive) else { return verified; }
        guard flush_tx(c) else { return verified; }
        var close_conn = false;
        var got_eof_rx = false;
        var interim_count: i64 = 0;
        loop {
            let outcome = try_consume_h1_client_response(c, interim_count);
            if outcome.status == H1ClientRespStatus.Complete {
                if outcome.ok_200 {
                    verified = goose_core::add_sat_i64(verified, 1);
                }
                close_conn = outcome.close_after;
                break;
            }
            guard outcome.status != H1ClientRespStatus.Malformed else { return verified; }
            guard wait_rx(c) else {
                got_eof_rx = true;
                break;
            }
        }
        if got_eof_rx && c.eof && !c.closed {
            let eof_outcome = try_consume_h1_client_response(c, interim_count);
            if eof_outcome.status == H1ClientRespStatus.Complete && eof_outcome.ok_200 {
                return verified + 1;
            }
            return verified;
        }
        if close_conn {
            return verified;
        }
    }
    return verified;
}

// Sleeps for `delay_ms` and returns `1` on expiration or `2` on cancellation.
coro fn wait_timer_or_cancel(delay_ms: u64) -> i64 yield Wait resume Event {
    if sleep_ms(delay_ms) {
        return 1;
    }
    return 2;
}
