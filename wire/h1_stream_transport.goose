// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Transport-agnostic HTTP/1.1 client exchange over any compile-time <Io> stream.
// Satisfies `send_exchange` for `WireEngine<H1StreamTransport<Io>, Layers>` with zero net dependency.
namespace wing_wire;

import std;
import core;
import rfc.http;
import http.headers;
import http.headers.chunked_fsm;
import http.request;
import http.response;
import .h1;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

const H1_STREAM_ERR_BAD_URL:    i32 = -10;
const H1_STREAM_ERR_ENCODE:     i32 = -11;
const H1_STREAM_ERR_IO_SEND:    i32 = -12;
const H1_STREAM_ERR_IO_RECV:    i32 = -13;
const H1_STREAM_ERR_BAD_HEAD:   i32 = -14;
const H1_STREAM_ERR_BODY_TRUNC: i32 = -15;
const H1_STREAM_MAX_BODY_BYTES: i64 = 67108864;

// Zero-allocation HTTP/1.1 exchange driver wrapping any `<Io>` implementing
// `core::stream_send`, `core::stream_recv`, and `core::stream_close`.
struct H1StreamTransport<Io> {
    io:         Io,
    timeout_ms: u32 = 5000,
}

fn stream_send_all<Io>(io: Io&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    for _ in data.len {
        guard off >= 0 && off < data.len else { return true; }
        let sent = core::stream_send(io, data[off..]) as i64;
        guard sent > 0 else { return false; }
        let rem = data.len - off;
        if sent >= rem {
            return true;
        }
        off += sent;
    }
    return off >= data.len;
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
        guard rx_buf.len < rx_buf.cap else { return 0, false; }
        let avail = rx_buf.cap - rx_buf.len;
        var chunk: u8[4096] = [0; 4096];
        let want = min(avail, chunk.len);
        let n = core::stream_recv(io, chunk[..want], timeout_ms) as i64;
        guard n > 0 && n <= want && rx_buf.try_append(chunk[..n]) else { return 0, false; }
    }
    return 0, false;
}

fn read_h1_stream_final_head<Io>(
    io:         Io&,
    timeout_ms: u32,
    rx_buf:     u8[..16384]&,
    out_status: u16&,
    out_hdrs:   http::HeaderMap&,
) -> i64, bool {
    // RFC 9110 Section 15.2: Skip up to 8 interim 1xx responses (excluding 101 Switching Protocols).
    for _ in 8 {
        out_hdrs.clear();
        let body_off, ok = read_h1_stream_response_head(io, timeout_ms, rx_buf, out_status, out_hdrs);
        guard ok else { return 0, false; }
        if out_status >= 100 && out_status <= 199 && out_status != 101 {
            rx_buf.compact_wire_buffer(body_off);
            continue;
        }
        return body_off, true;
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
    guard content_len >= 0 && content_len <= H1_STREAM_MAX_BODY_BYTES else { return false; }
    let take_init = min(initial.len, content_len);
    if take_init > 0 {
        out_body.append(initial[..take_init]);
    }
    var rem = content_len - take_init;
    var chunk: u8[4096] = [0; 4096];
    while rem > 0 {
        let want = min(rem, chunk.len);
        let n = core::stream_recv(io, chunk[..want], timeout_ms) as i64;
        guard n > 0 && n <= want else { return false; }
        out_body.append(chunk[..n]);
        rem -= n;
    }
    return true;
}

fn feed_h1_chunked_slice(
    dec:      http_internal::ChunkFsmDecoder&,
    src:      const u8[:],
    out_body: u8[>..]&,
) -> http_internal::ChunkFsmStatus {
    let slen = src.len;
    var pos: i64 = 0;
    while pos < slen {
        let st, consumed, payload = http_internal::chunk_fsm_feed(dec, src[pos..]);
        if payload.len > 0 {
            guard out_body.len + payload.len <= H1_STREAM_MAX_BODY_BYTES else {
                return http_internal::ChunkFsmStatus.Error;
            }
            out_body.append(payload);
        }
        if st == http_internal::ChunkFsmStatus.Complete || st == http_internal::ChunkFsmStatus.Error {
            return st;
        }
        guard consumed > 0 else { return http_internal::ChunkFsmStatus.Error; }
        pos += consumed;
    }
    return http_internal::ChunkFsmStatus.NeedMore;
}

fn read_h1_stream_body_chunked<Io>(
    io:         Io&,
    timeout_ms: u32,
    initial:    const u8[:],
    out_body:   u8[>..]&,
) -> bool {
    var dec = http_internal::new_chunk_fsm_decoder();
    if initial.len > 0 {
        let st0 = feed_h1_chunked_slice(dec, initial, out_body);
        if st0 == http_internal::ChunkFsmStatus.Complete { return true; }
        guard st0 != http_internal::ChunkFsmStatus.Error else { return false; }
    }
    var buf: u8[4096] = [0; 4096];
    while true {
        let n = core::stream_recv(io, buf[..], timeout_ms);
        guard n > 0 else { return false; }
        let st = feed_h1_chunked_slice(dec, buf[..n], out_body);
        if st == http_internal::ChunkFsmStatus.Complete { return true; }
        guard st != http_internal::ChunkFsmStatus.Error else { return false; }
    }
    return false;
}

fn read_h1_stream_body_eof<Io>(
    io:         Io&,
    timeout_ms: u32,
    initial:    const u8[:],
    out_body:   u8[>..]&,
) -> bool {
    guard initial.len <= H1_STREAM_MAX_BODY_BYTES else { return false; }
    if initial.len > 0 {
        out_body.append(initial);
    }
    var buf: u8[4096] = [0; 4096];
    while true {
        let n = core::stream_recv(io, buf[..], timeout_ms);
        if n == 0 { return true; }
        guard n > 0 && out_body.len + n <= H1_STREAM_MAX_BODY_BYTES else { return false; }
        out_body.append(buf[..n]);
    }
    return false;
}

inline fn is_h1_bodyless_response(method: const u8[:], status: u16) -> bool {
    // RFC 9112 Section 6.3: Message Body Length - HEAD, 1xx, 204, and 304 responses carry no body.
    return method.eq_ascii_fold(rfc::METHOD_HEAD)
        || status == 204
        || status == 304
        || (status >= 100 && status <= 199);
}

inline fn has_chunked_final_transfer_coding(te_str: const u8[:]) -> bool {
    let _, tail, has_comma = te_str.rsplit_once_byte(',');
    let last = if has_comma { tail.trim_lws() } else { te_str.trim_lws() };
    return last.eq_ascii_fold("chunked");
}

// Encodes `req` over `t.io` and decodes the HTTP/1.1 response into `res` (RFC 9112 Section 6.3).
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
    let body_off, ok_head = read_h1_stream_final_head(t.io, t.timeout_ms, rx_buf, status, res.headers);
    guard ok_head else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
    }
    res.status_code = status as i32;
    if is_h1_bodyless_response(req.method[..], status) {
        return core::LayerVerdict.Continue;
    }

    let te_str = http::get_header(res.headers, "Transfer-Encoding").trim_lws();
    if te_str.len > 0 {
        guard has_chunked_final_transfer_coding(te_str) else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
        }
        guard read_h1_stream_body_chunked(t.io, t.timeout_ms, rx_buf[body_off..], res.body) else {
            res.body.clear();
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        return core::LayerVerdict.Continue;
    }

    let cl_str = http::get_header(res.headers, "Content-Length").trim_lws();
    if cl_str.len > 0 {
        let cl_val, ok_cl = cl_str.parse_u64_dec();
        guard ok_cl && cl_val <= (H1_STREAM_MAX_BODY_BYTES as u64) else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        guard read_h1_stream_body_fixed(t.io, t.timeout_ms, rx_buf[body_off..], cl_val as i64, res.body) else {
            res.body.clear();
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        return core::LayerVerdict.Continue;
    }

    guard read_h1_stream_body_eof(t.io, t.timeout_ms, rx_buf[body_off..], res.body) else {
        res.body.clear();
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
    }
    return core::LayerVerdict.Continue;
}
