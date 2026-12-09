// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Stackless HTTP/1.1 keep-alive server, client, and timer coroutines over sans-IO codecs.
namespace wing_async;

import std;
import wing from "..";
import .protocol;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace wire = wing_wire;

// Checks whether an HTTP/1.x request carries `Connection: close` or uses HTTP/1.0 without keep-alive.
fn request_wants_close(req: const http::Request&) -> bool {
    let conn_hdr = http::header(req, "connection");
    if conn_hdr.len > 0 {
        if conn_hdr.eq_ascii_fold("close") {
            return true;
        }
        if conn_hdr.eq_ascii_fold("keep-alive") {
            return false;
        }
    }
    return req.is_http10;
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

// Parses one buffered HTTP/1.1 response from `c.rx` without holding nonfixed state across yields.
// Returns `(complete, ok_status, consumed_bytes)`.
fn try_consume_h1_client_response(c: AsyncConn&<u32 in g_async_conns.items>) -> bool, bool {
    let rx_b = take(c.rx);
    guard rx_b else { return false, false; }
    if rx_b.data.len == 0 {
        let prev_rx = replace(c.rx, rx_b);
        if prev_rx {
            g_async_bufs.release(prev_rx);
        }
        return false, false;
    }
    var complete = false;
    var ok_200 = false;
    {
        var res = http::Response { .. };
        let ok_parse, consumed = server::parse_http1_wire_response(rx_b.data[..], res);
        if ok_parse && consumed > 0 && consumed <= rx_b.data.len {
            complete = true;
            ok_200 = res.status_code == HTTP_STATUS_OK;
            rx_b.data.compact_wire_buffer(consumed);
        }
    }
    let prev_rx = replace(c.rx, rx_b);
    if prev_rx {
        g_async_bufs.release(prev_rx);
    }
    return complete, ok_200;
}

// Serves keep-alive HTTP/1.1 requests straight-line on `c`, returning total served count.
coro fn serve_http1(c: AsyncConn&<u32 in g_async_conns.items>) -> i64 yield Wait resume Event {
    var batch: i64 = 0;
    loop {
        let has_reply, close_after = try_process_h1_ingress(c);
        if has_reply {
            c.requests_served = core::add_sat_i64(c.requests_served, 1);
            batch = core::add_sat_i64(batch, 1);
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
    for req_idx in count {
        let keep_alive = (req_idx + 1) < count;
        guard prepare_h1_client_request(c, "/ping", keep_alive) else { return verified; }
        guard flush_tx(c) else { return verified; }
        loop {
            let done, ok_200 = try_consume_h1_client_response(c);
            if done {
                if ok_200 {
                    verified = core::add_sat_i64(verified, 1);
                }
                break;
            }
            guard wait_rx(c) else { return verified; }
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
