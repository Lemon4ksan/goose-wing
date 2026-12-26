// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Transport-Agnostic HTTP/1.1 Stream Driver ===
//
// Satisfies `send_exchange` for `WireEngine<H1StreamTransport<Io>, Layers>` with no net dep.
//
// Exchange flow:
//   validate URL/framing -> wire::encode_h1_request -> stream_send_all
//     -> skip 1xx Early Hints -> read final head -> fixed / chunked / EOF body
//
// Usage:
//   var transport = wire::H1StreamTransport<MyIo> { io: io, timeout_ms: 5000 };
//   let verdict = wire::send_exchange(transport, req, res);
namespace wing_wire;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.early_hints;
import http.headers;
import http.headers.chunked;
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
    io:                Io,
    timeout_ms:        u32        = 5000,
    pending_tunnel_rx: u8[..4096] = [],
}

// Drains buffered post-CONNECT tunnel bytes before delegating subsequent reads to `t.io`.
fn recv_slice<Io>(t: H1StreamTransport<Io>&, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    if t.pending_tunnel_rx.len > 0 {
        let take = min(dst.len, t.pending_tunnel_rx.len);
        dst[..take].copy_from(t.pending_tunnel_rx[..take]);
        t.pending_tunnel_rx.compact_wire_buffer(take);
        return take as i32;
    }
    return core::stream_recv(t.io, dst, timeout_ms);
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

fn format_h1_stream_target<B>(url_val: const url::Url&, out: B&) -> bool {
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
    rx_buf:     u8[..65536]&,
    out_status: u16&,
    out_hdrs:   http::HeaderMap&,
) -> i64, bool {
    let start = core::monotonic_now();
    let tmo_i64: i64 = timeout_ms;
    loop {
        if rx_buf.len > 0 {
            let body_off, err = decode_h1_response_head(rx_buf[..], out_status, out_hdrs);
            if err == http::HeaderParseError.None {
                return body_off, true;
            }
            guard err == http::HeaderParseError.Incomplete else { return 0, false; }
        }
        guard rx_buf.len < rx_buf.cap else { return 0, false; }
        var step_tmo = timeout_ms;
        if tmo_i64 > 0 {
            let elapsed_ms = core::duration_since(core::monotonic_now(), start).as_millis();
            guard elapsed_ms < tmo_i64 else { return 0, false; }
            step_tmo = max(1, min(tmo_i64, tmo_i64 - elapsed_ms)) as u32;
        }
        let avail = rx_buf.cap - rx_buf.len;
        var chunk: u8[4096] = [0; 4096];
        let want = min(avail, chunk.len);
        let n = core::stream_recv(io, chunk[..want], step_tmo) as i64;
        guard n > 0 && n <= want && rx_buf.try_append(chunk[..n]) else { return 0, false; }
    }
    return 0, false;
}

fn append_h1_stream_early_hints(hdrs: const http::HeaderMap&, out_hints: http::EarlyHintsResponse&) {
    var tmp_links: http::EarlyHintLink[..8] = [];
    for &e in hdrs.entries {
        guard http::entry_name(hdrs, e).eq_ascii_fold("link") else { continue; }
        tmp_links.clear();
        if http::parse_link_header(http::entry_value(hdrs, e), tmp_links) {
            for &lk in tmp_links {
                guard out_hints.links.try_push(lk) else { break; }
                out_hints.is_valid = true;
            }
        }
    }
}

// Defense(h1-stream-resp-framing): Rejects Transfer-Encoding/Content-Length on interim 1xx
// responses and Transfer-Encoding on HTTP/1.0 (RFC 9112 Sections 6.1 and 6.3).
fn read_h1_stream_final_head<Io>(
    io:              Io&,
    timeout_ms:      u32,
    rx_buf:          u8[..65536]&,
    out_status:      u16&,
    out_hdrs:        http::HeaderMap&,
    out_early_hints: http::EarlyHintsResponse&,
) -> i64, bool {
    // RFC 9110 Section 15.2: Skip up to 8 interim 1xx responses (excluding 101 Switching Protocols).
    for _ in 8 {
        out_hdrs.clear();
        let body_off, ok = read_h1_stream_response_head(io, timeout_ms, rx_buf, out_status, out_hdrs);
        guard ok else { return 0, false; }
        if out_status >= 100 && out_status <= 199 && out_status != 101 {
            guard !http::has_header(out_hdrs, "Transfer-Encoding") &&
                  !http::has_header(out_hdrs, "Content-Length") else {
                return 0, false;
            }
            if out_status == (rfc::STATUS_EARLY_HINTS as u16) {
                append_h1_stream_early_hints(out_hdrs, out_early_hints);
            }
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

inline fn append_chunked_trailer_step(
    is_tr:       bool,
    tr_start:    i64,
    consumed:    i64,
    remaining:   const u8[:],
    trailer_buf: u8[..4096]&,
) -> bool {
    if is_tr && consumed > 0 {
        return consumed <= remaining.len && trailer_buf.try_append(remaining[..consumed]);
    }
    if tr_start >= 0 && tr_start < consumed && consumed <= remaining.len {
        return trailer_buf.try_append(remaining[tr_start..consumed]);
    }
    return true;
}

inline fn finalize_chunked_trailers_if_done(
    st:           http_internal::ChunkFsmStatus,
    trailer_buf:  const u8[..4096]&,
    out_trailers: http::HeaderMap&,
) -> http_internal::ChunkFsmStatus {
    guard st == http_internal::ChunkFsmStatus.Complete && trailer_buf.len > 0 else {
        return st;
    }
    var tr_cur: i64 = 0;
    let tr_err = http::parse_chunked_trailers_with_out(trailer_buf[..], tr_cur, out_trailers);
    return if tr_err == http::ChunkedDecodeError.None { st } else { http_internal::ChunkFsmStatus.Error };
}

fn feed_h1_chunked_slice(
    dec:          http_internal::ChunkFsmDecoder&,
    src:          const u8[:],
    out_body:     u8[>..]&,
    trailer_buf:  u8[..4096]&,
    out_trailers: http::HeaderMap&,
) -> http_internal::ChunkFsmStatus {
    let slen = src.len;
    var pos: i64 = 0;
    while pos < slen {
        let is_tr = (dec.state & 0x1000000000000000) != 0;
        let remaining = src[pos..];
        let raw_st, consumed, payload = http_internal::chunk_fsm_feed(dec, remaining);
        guard append_chunked_trailer_step(is_tr, dec.last_trailer_start, consumed, remaining, trailer_buf) else {
            return http_internal::ChunkFsmStatus.Error;
        }
        if payload.len > 0 {
            guard out_body.len <= H1_STREAM_MAX_BODY_BYTES &&
                  payload.len <= H1_STREAM_MAX_BODY_BYTES - out_body.len else {
                return http_internal::ChunkFsmStatus.Error;
            }
            out_body.append(payload);
        }
        let st = finalize_chunked_trailers_if_done(raw_st, trailer_buf, out_trailers);
        if st == http_internal::ChunkFsmStatus.Complete || st == http_internal::ChunkFsmStatus.Error {
            return st;
        }
        guard consumed > 0 && consumed <= remaining.len else { return http_internal::ChunkFsmStatus.Error; }
        pos += consumed;
    }
    return http_internal::ChunkFsmStatus.NeedMore;
}

fn read_h1_stream_body_chunked<Io>(
    io:           Io&,
    timeout_ms:   u32,
    initial:      const u8[:],
    out_body:     u8[>..]&,
    out_trailers: http::HeaderMap&,
) -> bool {
    var dec = http_internal::new_chunk_fsm_decoder();
    var trailer_buf: u8[..4096] = [];
    if initial.len > 0 {
        let st0 = feed_h1_chunked_slice(dec, initial, out_body, trailer_buf, out_trailers);
        if st0 == http_internal::ChunkFsmStatus.Complete { return true; }
        guard st0 != http_internal::ChunkFsmStatus.Error else { return false; }
    }
    var buf: u8[4096] = [0; 4096];
    loop {
        let n = core::stream_recv(io, buf[..], timeout_ms);
        guard n > 0 && n <= buf.len else { return false; }
        let st = feed_h1_chunked_slice(dec, buf[..n], out_body, trailer_buf, out_trailers);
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
    loop {
        let n = core::stream_recv(io, buf[..], timeout_ms);
        if n == 0 { return true; }
        guard n > 0 && n <= buf.len && out_body.len + n <= H1_STREAM_MAX_BODY_BYTES else { return false; }
        out_body.append(buf[..n]);
    }
    return false;
}

inline fn is_h1_bodyless_response(method: const u8[:], status: u16) -> bool {
    // RFC 9112 Section 6.3: Message Body Length - HEAD, 1xx, 204, and 304 responses carry no body.
    // RFC 9110 Section 9.3.6: any 2xx response to CONNECT switches to tunnel mode.
    return method.eq_ascii_fold(rfc::METHOD_HEAD)
        || status == 204
        || status == 304
        || (status >= 100 && status <= 199)
        || (method.eq_ascii_fold(rfc::METHOD_CONNECT) && status >= 200 && status < 300);
}

fn collect_stream_te_header(headers: const http::HeaderMap&, out_te: u8[..256]&) -> bool {
    for &hdr in headers.entries {
        guard http::entry_name(headers, hdr).eq_ascii_fold("transfer-encoding") else { continue; }
        let val = http::entry_value(headers, hdr).trim_lws();
        guard val.len > 0 else { return false; }
        if out_te.len > 0 {
            guard out_te.try_append(", ") else { return false; }
        }
        guard out_te.try_append(val) else { return false; }
    }
    return out_te.len > 0;
}

fn classify_stream_te_codings(te: const u8[:]) -> i32 {
    let trimmed = te.trim_lws();
    guard trimmed.len > 0 && !goose_core::starts_with(trimmed, ",") && !goose_core::ends_with(trimmed, ",") else {
        return 0;
    }
    var rem = trimmed;
    var seen_chunked = false;
    var last_chunked = false;
    while rem.len > 0 {
        let head, tail, has_comma = rem.split_once_unquoted_byte(',');
        let piece = head.trim_lws();
        guard piece.len > 0 && http::is_valid_transfer_coding(piece) else { return 0; }
        let tok_raw, _, has_semi = piece.split_once_unquoted_byte(';');
        last_chunked = tok_raw.trim_lws().eq_ascii_fold("chunked");
        if last_chunked {
            guard !has_semi && !seen_chunked else { return 0; }
            seen_chunked = true;
        }
        if !has_comma { break; }
        rem = tail;
    }
    return if last_chunked { 1 } else { -1 };
}

fn validate_stream_content_length(headers: const http::HeaderMap&) -> u64, bool {
    var found = false;
    var first_val = 0 as u64;
    for &hdr in headers.entries {
        guard http::entry_name(headers, hdr).eq_ascii_fold("content-length") else { continue; }
        let val = http::entry_value(headers, hdr).trim_lws();
        let parsed, ok = val.parse_u64_dec();
        guard ok && parsed <= (H1_STREAM_MAX_BODY_BYTES as u64) else { return 0, false; }
        if !found {
            first_val = parsed;
            found = true;
        } else {
            guard parsed == first_val else { return 0, false; }
        }
    }
    return first_val, found;
}

fn read_h1_stream_framed_body<Io>(
    t:        H1StreamTransport<Io>&,
    res:      http::Response&,
    leftover: const u8[:],
) -> core::LayerVerdict {
    let has_te = http::has_header(res.headers, "Transfer-Encoding");
    let has_cl = http::has_header(res.headers, "Content-Length");
    // RFC 9112 Section 6.3: Reject HTTP/1.0 Transfer-Encoding or conflicting TE + Content-Length.
    if has_te {
        guard !has_cl && res.headers.http_minor > 0 else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
        }
        var te_combined: u8[..256] = [];
        guard collect_stream_te_header(res.headers, te_combined) else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
        }
        let te_mode = classify_stream_te_codings(te_combined[..]);
        // RFC 9112 Section 6.1: only chunked final transfer coding is decoded by the stream transport;
        // non-chunked final codings would require close-delimited framing and are rejected.
        guard te_mode == 1 else {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
        }
        guard read_h1_stream_body_chunked(t.io, t.timeout_ms, leftover, res.body, res.trailers) else {
            res.body.clear();
            res.trailers.clear();
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        let head_te, _, has_comma = te_combined[..].rsplit_once_byte(',');
        let rem_te = head_te.trim_lws();
        if has_comma && rem_te.len > 0 && !rem_te.eq_ascii_fold("identity") {
            http::set_header(res.headers, "Transfer-Encoding", rem_te);
        } else {
            http::remove_header_by_name(res.headers, "transfer-encoding");
        }
        return core::LayerVerdict.Continue;
    } else if has_cl {
        let cl_val, ok_cl = validate_stream_content_length(res.headers);
        guard ok_cl else { return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD }; }
        guard read_h1_stream_body_fixed(t.io, t.timeout_ms, leftover, cl_val as i64, res.body) else {
            res.body.clear();
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
        }
        return core::LayerVerdict.Continue;
    }

    guard read_h1_stream_body_eof(t.io, t.timeout_ms, leftover, res.body) else {
        res.body.clear();
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BODY_TRUNC };
    }
    return core::LayerVerdict.Continue;
}

inline fn is_forbidden_trace_content(method: const u8[:], body_len: i64, has_cl: bool) -> bool {
    // RFC 9110 Section 9.3.8: TRACE - A client MUST NOT generate content in a TRACE request.
    return method.eq_ascii_fold("TRACE") && (body_len > 0 || has_cl);
}

// Defense(h1-stream-req-framing): Rejects outbound Transfer-Encoding and requires Content-Length
// to match req.body.len even for empty bodies before single-shot encode_h1_request.
fn validate_h1_stream_request_framing(req: const http::Request&) -> bool {
    guard !http::has_header(req.headers, "Transfer-Encoding") else { return false; }
    let has_cl = http::has_header(req.headers, "Content-Length");
    guard !is_forbidden_trace_content(req.method[..], req.body.len, has_cl) else { return false; }
    if req.method[..].eq_ascii_fold(rfc::METHOD_CONNECT) {
        guard req.body.len == 0 && !has_cl else { return false; }
    }
    guard has_cl else { return true; }
    let cl_val, ok_cl = validate_stream_content_length(req.headers);
    return ok_cl && (cl_val as i64) == req.body.len;
}

fn format_h1_stream_connect_authority<B>(url_val: const url::Url&, out: B&) -> bool {
    var host: u8[..280] = [];
    url::format_outgoing_host(url_val, host);
    guard host.len > 0 && out.try_append(host[..]) else { return false; }
    guard url_val.port < 0 else { return true; }
    let eff_port = url::effective_port(url_val);
    guard eff_port > 0 && eff_port <= 65535 else { return false; }
    var port_buf: u8[..8] = [];
    goose_core::format_i64_dec(eff_port as i64, port_buf);
    return out.try_push(':') && out.try_append(port_buf[..]);
}

fn finish_h1_stream_exchange<Io>(
    t:        H1StreamTransport<Io>&,
    method:   const u8[:],
    status:   u16,
    res:      http::Response&,
    leftover: const u8[:],
) -> core::LayerVerdict {
    // Defense(connect-tunnel-handoff): RFC 9110 Section 9.3.6 bytes arriving after a 2xx
    // CONNECT head belong to the tunnel, never res.body; keep them for subsequent recv_slice.
    if method.eq_ascii_fold(rfc::METHOD_CONNECT) && status >= 200 && status < 300 {
        if leftover.len > 0 && !t.pending_tunnel_rx.try_append(leftover) {
            return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
        }
        return core::LayerVerdict.Continue;
    }
    if is_h1_bodyless_response(method, status) {
        return core::LayerVerdict.Continue;
    }
    return read_h1_stream_framed_body(t, res, leftover);
}

// Encodes `req` over `t.io` and decodes the HTTP/1.1 response into `res` (RFC 9112 Section 6.3).
fn send_exchange<Io>(
    t:   H1StreamTransport<Io>&,
    req: const http::Request&,
    res: http::Response&,
) -> core::LayerVerdict {
    t.pending_tunnel_rx.clear();
    guard validate_h1_stream_request_framing(req) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_ENCODE };
    }
    let url_val, url_err = url::parse(req.url[..]);
    guard url_err == url::ParseError.None else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_URL };
    }
    var target: u8[>..]   = [];
    var host:   u8[..280] = [];
    url::format_outgoing_host(url_val, host);
    let target_ok = if req.method[..].eq_ascii_fold(rfc::METHOD_CONNECT) {
        format_h1_stream_connect_authority(url_val, target)
    } else {
        format_h1_stream_target(url_val, target)
    };
    guard host.len > 0 && target_ok else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_URL };
    }
    var wire_req: u8[>..] = [];
    guard encode_h1_request(
        req.method[..], target[..], host[..], req.headers, req.body[..], H1HeaderFilterMode.PreserveAll, wire_req,
    ) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_ENCODE };
    }
    guard stream_send_all(t.io, wire_req[..]) else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_IO_SEND };
    }

    var rx_buf: u8[..65536] = [];
    var status: u16         = 0;
    res.headers.clear();
    res.trailers.clear();
    res.body.clear();
    res.early_hints = http::EarlyHintsResponse { .. };
    let body_off, ok_head = read_h1_stream_final_head(
        t.io, t.timeout_ms, rx_buf, status, res.headers, res.early_hints,
    );
    guard ok_head && body_off >= 0 && body_off <= rx_buf.len else {
        return core::LayerVerdict.Abort { err_code: H1_STREAM_ERR_BAD_HEAD };
    }
    res.status_code = status as i32;
    return finish_h1_stream_exchange(t, req.method[..], status, res, rx_buf[body_off..]);
}
