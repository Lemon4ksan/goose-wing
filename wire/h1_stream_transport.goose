// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Transport-agnostic HTTP/1.1 client exchange over any compile-time <Io> stream.
// Satisfies `send_exchange` for `WireEngine<H1StreamTransport<Io>, Layers>` with zero net dependency.
namespace wire;

import std;
import core;
import rfc.http;
import http.headers;
import http.request;
import http.response;
import .h1;

const H1_STREAM_ERR_BAD_URL:    i32 = -10;
const H1_STREAM_ERR_ENCODE:     i32 = -11;
const H1_STREAM_ERR_IO_SEND:    i32 = -12;
const H1_STREAM_ERR_IO_RECV:    i32 = -13;
const H1_STREAM_ERR_BAD_HEAD:   i32 = -14;
const H1_STREAM_ERR_BODY_TRUNC: i32 = -15;

// Zero-allocation HTTP/1.1 exchange driver wrapping any `<Io>` implementing
// `core::stream_send`, `core::stream_recv`, and `core::stream_close`.
struct H1StreamTransport<Io> {
    io:         Io,
    timeout_ms: u32 = 5000,
}

fn stream_send_all<Io>(io: Io&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let sent = core::stream_send(io, data[off..]);
        guard sent > 0 else { return false; }
        off = core::add_sat_i64(off, sent);
    }
    return true;
}

fn format_h1_stream_target(url_val: const core::Url&, out: u8[..4096]&) -> bool {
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

fn read_h1_stream_response_head<Io>(
    io:         Io&,
    timeout_ms: u32,
    rx_buf:     u8[..16384]&,
    out_status: u16&,
    out_hdrs:   http::HeaderMap&,
) -> i64, bool {
    for _ in 64 {
        if rx_buf.len > 0 {
            let body_off, err = decode_h1_response_head(rx_buf[..], out_status, out_hdrs);
            if err == http::HeaderParseError.None {
                return body_off, true;
            }
            guard err == http::HeaderParseError.Incomplete else { return 0, false; }
        }
        let avail = core::sub_sat_i64(rx_buf.cap, rx_buf.len);
        guard avail > 0 else { return 0, false; }
        var chunk: u8[4096] = [0; 4096];
        let want = min(avail, chunk.len);
        let n = core::stream_recv(io, chunk[..want], timeout_ms);
        guard n > 0 && rx_buf.try_append(chunk[..n]) else { return 0, false; }
    }
    return 0, false;
}

fn read_h1_stream_body_fixed<Io>(
    io:          Io&,
    timeout_ms:  u32,
    initial:     const u8[:],
    content_len: i64,
    out_body:    u8[>..]&,
) -> bool {
    guard content_len >= 0 else { return false; }
    let take_init = min(initial.len, content_len);
    if take_init > 0 {
        out_body.append(initial[..take_init]);
    }
    var rem = core::sub_sat_i64(content_len, take_init);
    var chunk: u8[4096] = [0; 4096];
    while rem > 0 {
        let want = min(rem, chunk.len);
        let n = core::stream_recv(io, chunk[..want], timeout_ms);
        guard n > 0 else { return false; }
        out_body.append(chunk[..n]);
        rem = core::sub_sat_i64(rem, n);
    }
    return true;
}

// Encodes `req` over `t.io` and decodes the HTTP/1.1 response into `res`.
fn send_exchange<Io>(
    t:   H1StreamTransport<Io>&,
    req: const http::Request&,
    res: http::Response&,
) -> core::LayerVerdict {
    let url_val, url_err = core::parse_url(req.url[..]);
    guard url_err == core::UrlParseError.None else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_URL };
    }
    var target: u8[..4096] = [];
    var host:   u8[..280]  = [];
    core::format_outgoing_host(url_val, host);
    guard host.len > 0 && format_h1_stream_target(url_val, target) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_URL };
    }
    var wire_req: u8[..16384] = [];
    guard encode_h1_request(
        req.method[..], target[..], host[..], req.headers, req.body[..], H1HeaderFilterMode.PreserveAll, wire_req,
    ) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_ENCODE };
    }
    guard stream_send_all(t.io, wire_req[..]) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_IO_SEND };
    }

    var rx_buf: u8[..16384] = [];
    var status: u16         = 0;
    res.headers.clear();
    res.body.clear();
    let body_off, ok_head = read_h1_stream_response_head(t.io, t.timeout_ms, rx_buf, status, res.headers);
    guard ok_head else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
    }
    res.status_code = status as i32;
    let cl_str = http::get_header(res.headers, "Content-Length").trim_lws();
    if cl_str.len > 0 && !req.method[..].eq_ascii_fold(rfc::METHOD_HEAD) {
        let cl_val, ok_cl = cl_str.parse_u64_dec();
        guard ok_cl && cl_val <= 67108864 else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        guard read_h1_stream_body_fixed(t.io, t.timeout_ms, rx_buf[body_off..], cl_val as i64, res.body) else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
    } else if body_off < rx_buf.len && !req.method[..].eq_ascii_fold(rfc::METHOD_HEAD) {
        res.body.append(rx_buf[body_off..]);
    }
    return core::LayerVerdict.Continue;
}
