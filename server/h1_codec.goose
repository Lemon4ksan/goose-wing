// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP/1.1 wire request parser, status/header serializer, chunked framer, and date cache (RFC 9110, RFC 9112).
// ============================================================================
// HTTP/1.1 Wire Parser & Response Serializer (server/h1_codec.goose)
// ----------------------------------------------------------------------------
//   wire bytes -> parse_http1_request_line -> parse_http1_headers_stream
//     -> parse_http1_wire_request_with_limits (RFC 9110 / RFC 9112 checks)
//   response + CachedHttpDate -> serialize_http1_response / error serializers
//
// Usage:
//   let st = server::parse_http1_wire_request_with_limits(wire, req, 16384, 65536);
//   let ok = server::is_h2_client_preface(wire);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import http.headers;
import http.headers.lexical;
import http.headers.chunked;
import http.headers.perfect_hash;
import net.tcp;
import http.request;
import http.response;
import .prof_hooks;
import .h1_codec_internal;
import .h1_serialize_internal;
import .internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server_internal = wing_server_internal;
namespace server_prof = wing_server_prof;

// RFC 3986 §3.2.2 & RFC 9112 §3.2: Validates structural host header integrity.
fn validate_host_header_structure(host_val: const u8[:]) -> bool {
    guard host_val.len > 0 else { return true; }
    if host_val[0] != '[' {
        for b in host_val {
            guard b != '[' && b != ']' else { return false; }
        }
        let col_idx = host_val.index_of_byte(':');
        guard col_idx >= 0 else { return true; }
        guard col_idx > 0 && col_idx < host_val.len else { return false; }
        return server_internal::validate_optional_host_port(host_val[(col_idx + 1)..]);
    }
    let close_idx = host_val.index_of_byte(']');
    guard close_idx > 1 && close_idx < host_val.len else { return false; }
    var comp_buf: u8[..64] = [];
    guard url::parse_and_compress_ipv6(host_val[1..close_idx], comp_buf) else { return false; }
    guard close_idx + 1 < host_val.len else { return true; }
    guard host_val[close_idx + 1] == ':' else { return false; }
    return server_internal::validate_optional_host_port(host_val[close_idx + 2..]);
}

// Controls whether parse_http1_request_line accepts forward-proxy absolute-form URIs (RFC 9112 §3.2.2).
enum RequestTargetMode {
    OriginOnly,
    AllowAbsoluteForm,
}

enum RequestTargetVerb {
    Regular,
    Connect,
    Options,
}

// Parses the HTTP/1.x request line (Method SP Request-URI SP HTTP-Version).
//
// Example:
//   req_line = "GET /index.html HTTP/1.1"
//   returns: true, out_req.method = "GET", out_req.url = "/index.html"
fn parse_http1_request_line<Req>(
    req_line:    const u8[:],
    out_req:     Req&,
    target_mode: RequestTargetMode = RequestTargetMode.OriginOnly,
) -> bool {
    let _prof = server_prof::lit_prof_enter("http1.req_line");
    defer server_prof::lit_prof_leave(_prof);
    guard req_line.len >= 14 else { return false; }

    let w0 = goose_core::read_le_u64(req_line, 0);
    let m_len, _ = server_internal::match_swar_method(w0);
    var sp1:  i64               = m_len;
    var verb: RequestTargetVerb = RequestTargetVerb.Regular;

    if m_len > 0 {
        if w0 == rfc::METHOD_CONNECT_U64 {
            verb = RequestTargetVerb.Connect;
        } else if w0 == rfc::METHOD_OPTIONS_U64 {
            verb = RequestTargetVerb.Options;
        }
    } else {
        sp1 = server_internal::swar_find_space(req_line, 0);
        guard sp1 > 0 && sp1 <= out_req.method.cap && sp1 < req_line.len else { return false; }
        let custom_method = req_line[..sp1];
        guard http::is_valid_header_name(custom_method) else { return false; }
        if custom_method == "CONNECT" {
            verb = RequestTargetVerb.Connect;
        } else if custom_method == "OPTIONS" {
            verb = RequestTargetVerb.Options;
        }
    }

    let p_lo = sp1 + 1;
    guard sp1 > 0 && sp1 <= req_line.len && p_lo >= 0 && p_lo < req_line.len else { return false; }
    let method_slice = req_line[..sp1];
    let sp2 = server_internal::swar_find_space(req_line, p_lo);
    guard sp2 > p_lo && sp2 < req_line.len && req_line.len - (sp2 + 1) == 8 else { return false; }
    let path_slice = req_line[p_lo..sp2];
    guard path_slice.len <= out_req.url.cap else { return false; }
    guard server_internal::validate_request_target_chars(path_slice) else { return false; }
    guard server_internal::validate_http1_request_target_for_mode(path_slice, verb, target_mode) else { return false; }

    let proto_u64 = goose_core::read_le_u64(req_line, sp2 + 1);
    guard proto_u64 == rfc::HTTP_VERSION_1_1_U64 || proto_u64 == rfc::HTTP_VERSION_1_0_U64 else { return false; }
    let _ = out_req.method.try_set(method_slice);
    let _ = out_req.url.try_set(path_slice);
    out_req.is_http10 = (proto_u64 == rfc::HTTP_VERSION_1_0_U64);
    return true;
}

var g_h1_parse_cache: server_internal::H1HeaderParseCache = server_internal::H1HeaderParseCache { .. };

// Parses raw HTTP/1.x header lines into HeaderItem entries and tracks presence bitmask.
// Uses single-pass SWAR scanning for header name, delimiter, value, and CTL validation.
//
// Example:
//   rest_headers = "Host: localhost\r\nUser-Agent: test\r\n\r\n"
//   returns: true, out_req.headers.len = 2
fn parse_http1_headers_stream<Req>(
    rest_headers:     const u8[:],
    out_req:          Req&,
    presence_tracker: http::HeaderPresenceTracker&,
    base_offset:      i64 = 0,
) -> bool {
    let _prof = server_prof::lit_prof_enter("http1.headers");
    defer server_prof::lit_prof_leave(_prof);
    if server_internal::try_restore_cached_headers_stream(rest_headers, out_req, presence_tracker) {
        return true;
    }
    server_internal::clear_request_headers_state(out_req);
    var cursor: i64 = 0;
    for _ in rest_headers.len {
        guard cursor >= 0 && cursor < rest_headers.len else { break; }
        // Empty line reached (RFC 9112 Section 2.1)
        if rest_headers[cursor] == '\r' && cursor + 1 < rest_headers.len && rest_headers[cursor + 1] == '\n' {
            break;
        }

        let ok_hdr = server_internal::parse_http1_wire_header_line(
            rest_headers,
            cursor,
            presence_tracker,
            out_req,
            base_offset,
        );
        guard ok_hdr else {
            let cap_ovf = presence_tracker.has_capacity_overflow;
            server_internal::clear_request_headers_state(out_req);
            presence_tracker = http::HeaderPresenceTracker { has_capacity_overflow: cap_ovf, .. };
            return false;
        }
    }
    guard server_internal::verify_headers_terminator_consumed(cursor, rest_headers.len) else {
        server_internal::clear_request_headers_state(out_req);
        presence_tracker = http::HeaderPresenceTracker { .. };
        return false;
    }
    server_internal::save_cached_headers_stream(rest_headers, out_req, presence_tracker);
    return true;
}

// Parses an incoming raw HTTP/1.1 request wire stream.
// Supports Content-Length and RFC 9112 Chunked Transfer Coding with Trailers.
// Enforces RFC 9112 Section 6.1 Smuggling Defense (TE/CL conflict detection).
// Returns (ok, total_bytes_consumed).
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: true, consumed = 35
fn parse_http1_wire_request<Req>(wire: const u8[:], out_req: Req&) -> bool, i64 {
    let st, consumed = parse_http1_wire_request_with_limits(wire, out_req, 8192, MAX_SERVER_BODY_LIMIT);
    return st == H1WireParseStatus.Ok, consumed;
}

// Outcome of HTTP/1.1 request wire parsing with explicit header and body DoS limit classification.
enum H1WireParseStatus {
    Ok,
    Incomplete,
    BadRequest,
    HeadersTooLarge,
    ContentTooLarge,
}

// Parses an incoming HTTP/1.1 wire request while enforcing configurable header and body byte ceilings.
// Distinguishes 431 (`HeadersTooLarge`), 413 (`ContentTooLarge`), incomplete segments, and 400 (`BadRequest`).
//
// Example:
//   wire = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n", max_header_bytes = 1024, max_body_bytes = 64
//   returns: H1WireParseStatus.ContentTooLarge, 0
fn parse_http1_wire_request_with_limits<Req>(
    wire:             const u8[:],
    out_req:          Req&,
    max_header_bytes: i64 = 16384,
    max_body_bytes:   i64 = MAX_SERVER_BODY_LIMIT,
) -> H1WireParseStatus, i64 {
    let eff_hdr = if max_header_bytes > 0 { max_header_bytes } else { 16384 };
    let pre_st = server_internal::inspect_h1_wire_header_limit(wire, eff_hdr);
    guard pre_st == H1WireParseStatus.Ok else {
        server_internal::clear_request_headers_state(out_req);
        return pre_st, 0;
    }

    var presence_tracker = http::HeaderPresenceTracker { .. };
    var body_start_idx: i64 = 0;
    guard server_internal::parse_http1_request_headers(wire, out_req, presence_tracker, body_start_idx, eff_hdr) else {
        return if presence_tracker.has_capacity_overflow {
            H1WireParseStatus.HeadersTooLarge
        } else {
            H1WireParseStatus.BadRequest
        }, 0;
    }
    let eff_body = if max_body_bytes >= 0 { max_body_bytes } else { MAX_SERVER_BODY_LIMIT };
    if (presence_tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0 {
        return server_internal::parse_http1_wire_chunked_body_with_limit(
            wire, body_start_idx, presence_tracker.te_idx, out_req, eff_body,
        );
    }
    let has_cl = (presence_tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    let cl_len = if has_cl { presence_tracker.parsed_cl } else { 0 };
    guard cl_len >= 0 else {
        server_internal::clear_request_headers_state(out_req);
        return H1WireParseStatus.BadRequest, 0;
    }
    if cl_len > eff_body {
        server_internal::clear_request_headers_state(out_req);
        return H1WireParseStatus.ContentTooLarge, 0;
    }
    let b_start = body_start_idx;
    let total_consumed = goose_core::add_sat_i64(b_start, cl_len);
    guard b_start >= 0 && b_start <= total_consumed && total_consumed <= wire.len else {
        return H1WireParseStatus.Incomplete, 0;
    }
    if cl_len > 0 {
        let _pbf = server_prof::lit_prof_enter("http1.body_framing");
        out_req.body.append(wire[b_start..total_consumed]);
        server_prof::lit_prof_leave(_pbf);
    }
    return H1WireParseStatus.Ok, total_consumed;
}

// Parses an incoming raw HTTP/1.1 response wire stream into a Response model.
// Supports Content-Length and RFC 9112 Chunked Transfer Coding with Trailers.
// Returns (ok, total_bytes_consumed).
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
//   returns: true, consumed = 42
// Defense(h1-fast-ct-and-bounds): Guards hdr_end + 4 <= 8192 before slicing header end; removing
// accepts oversized response headers.
fn parse_http1_wire_response<Res>(wire: const u8[:], out_res: Res&) -> bool, i64 {
    guard wire.len >= 4 else { return false, 0; }

    let hdr_end = goose_core::fast_find_crlfcrlf(wire);
    let header_end_idx = goose_core::add_sat_i64(hdr_end, 4);
    guard hdr_end >= 0 && header_end_idx >= 4 && header_end_idx <= 8192 && header_end_idx <= wire.len else {
        return false, 0;
    }
    let header_bytes = wire[..header_end_idx];

    let line_end = goose_core::find_crlf(header_bytes);
    let rest_start = goose_core::add_sat_i64(line_end, 2);
    guard line_end > 0 && line_end <= header_bytes.len && rest_start >= 2 && rest_start <= header_bytes.len else {
        return false, 0;
    }
    guard server_internal::parse_http1_wire_status_line(header_bytes[..line_end], out_res) else { return false, 0; }
    var committed = false;
    defer if !committed {
        server_internal::clear_parsed_wire_response(out_res);
    };

    // Parse headers
    let rest_headers = header_bytes[rest_start..];
    let ok_hdrs = server_internal::parse_http1_response_headers_block(
        rest_headers,
        out_res,
        line_end + 2,
    );
    guard ok_hdrs else { return false, 0; }

    out_res.trailers.clear();
    out_res.body.clear();
    out_res.presence_mask = server_internal::detect_response_presence_mask(out_res.headers);

    let framing, ok_frame = server_internal::inspect_response_framing_headers(out_res.headers);
    guard ok_frame else { return false, 0; }

    let is_empty_status = rfc::is_empty_body_status(out_res.status_code);

    // RFC 9112 Section 6.1: Transfer-Encoding - reject Transfer-Encoding in HTTP/1.0 responses.
    if framing.has_te {
        guard out_res.protocol[..] == "HTTP/1.1"
            && server_internal::validate_decodeable_chunked_te(framing.te_buf[..]) else {
            return false, 0;
        }
        // RFC 9112 Section 6.1: An intermediary or recipient processing chunked MUST remove Content-Length
        if framing.has_cl {
            server_internal::purge_conflicting_cl_from_response(out_res);
        }
        // RFC 9112 §6.3 Rule 1: 1xx, 204, and 304 responses NEVER have a message body
        if is_empty_status {
            committed = true;
            return true, header_end_idx;
        }
        let dec_err, chunked_consumed = http::decode_chunked_body_with_trailers(
            wire[header_end_idx..],
            out_res.body,
            out_res.trailers,
        );
        guard dec_err == http::ChunkedDecodeError.None else { return false, 0; }
        committed = true;
        return true, header_end_idx + chunked_consumed;
    }

    // Status 204 No Content, 304 Not Modified, or 1xx: MUST NOT include message body
    if is_empty_status {
        committed = true;
        return true, header_end_idx;
    }

    if framing.has_cl {
        let body_end = goose_core::add_sat_i64(header_end_idx, framing.cl_len);
        guard framing.cl_len >= 0 && framing.cl_len <= MAX_SERVER_BODY_LIMIT &&
              header_end_idx <= body_end && body_end <= wire.len else {
            return false, 0;
        }
        if framing.cl_len > 0 {
            out_res.body.append(wire[header_end_idx..body_end]);
        }
        committed = true;
        return true, body_end;
    }

    // Otherwise, consume remainder of stream up to MAX_SERVER_BODY_LIMIT
    if wire.len > header_end_idx {
        let rem_body = wire[header_end_idx..];
        guard rem_body.len <= MAX_SERVER_BODY_LIMIT else { return false, 0; }
        out_res.body.append(rem_body);
    }
    committed = true;
    return true, wire.len;
}

const DEFAULT_SERVER_HEADER: const u8[:] = "Server: goose-wing\r\n";

// Controls omission of automatic `Server` and `Date` response headers on HTTP/1.1 wire output.
enum ServerHeaderPolicy {
    Standard,
    OmitServer,
    OmitDate,
    OmitBoth,
}

// Formats the Date header at most once per second into a reusable pre-baked string.
// Eliminates repetitive wall-clock system calls and calendar math for every HTTP response.
struct CachedHttpDate {
    header_str:     u8[..64]  = [],
    fast_prefix:    u8[..160] = [],
    fast_prefix_v1: u8[..128] = [],
    last_sec:       i64       = 0,
    last_tsc:       u64       = 0,
}

fn get_cached_http_date_header(now_sec: i64 = 0) -> const u8[:] {
    server_internal::update_server_cached_date(server_internal::g_compat_date, now_sec);
    return server_internal::g_compat_date.header_str[..];
}

// Serializes only the HTTP/1.1 response status line and headers into out_wire,
// omitting the body. Used for zero-copy vectored transmission via tcp_send2.
fn serialize_http1_headers<Res, B>(
    res:               const Res&,
    server_name:       const u8[:],
    out_wire:          B&,
    now_sec:           i64                = 0,
    override_body_len: i64                = -1,
    header_policy:     ServerHeaderPolicy = ServerHeaderPolicy.Standard,
) {
    let _ = server_internal::try_serialize_http1_headers(
        res, server_name, out_wire, now_sec, override_body_len, header_policy,
    );
}

// Serializes a complete HTTP/1.1 response into raw wire bytes.
// Automatically uses chunked transfer encoding if Transfer-Encoding: chunked is requested or if trailers are present.
fn serialize_http1_response<Res, B>(
    res:           const Res&,
    server_name:   const u8[:],
    out_wire:      B&,
    now_sec:       i64                = 0,
    header_policy: ServerHeaderPolicy = ServerHeaderPolicy.Standard,
) {
    let _prof = server_prof::lit_prof_enter("http1.resp_serialize");
    defer server_prof::lit_prof_leave(_prof);
    let _ = server_internal::try_serialize_http1_response(res, server_name, out_wire, now_sec, header_policy);
}

// Sends an HTTP/1.1 response over a TCP socket using zero-copy Vectored I/O (tcp_send2 / WSASend / writev).
// Headers are serialized into wire_headers, and res.body is transmitted directly without copying into headers.
fn send_http1_response<Res, B>(fd: i64, res: const Res&, server_name: const u8[:], wire_headers: B&) -> i32 {
    wire_headers.clear();
    let is_empty_status = rfc::is_empty_body_status(res.status_code);
    if !is_empty_status && (server_internal::response_has_te_header(res) || res.trailers.entries.len > 0) {
        if res.trailers.entries.len > 0 || server_internal::response_has_chunked_te(res) {
            guard server_internal::try_serialize_http1_chunked_response(res, server_name, 4096, wire_headers) else {
                wire_headers.clear();
                return -1;
            }
            return net::tcp_send(fd, wire_headers[..]);
        }
    }

    guard server_internal::try_serialize_http1_headers(res, server_name, wire_headers) else {
        wire_headers.clear();
        return -1;
    }
    if res.body.len == 0 || is_empty_status {
        return net::tcp_send(fd, wire_headers[..]);
    }
    return net::tcp_send2(fd, wire_headers[..], res.body[..]);
}

// Defense(h1-iov-consume): Lets net::tcp_sendv consume cur in place (no double-skip) and tracks total_sent as i64.
fn send_iovec_array_all(fd: i64, arr: core::IoVecArray&) -> i32 {
    var total_sent: i64 = 0;
    var cur = arr;
    while cur.iovec_count() > 0 {
        let sent = net::tcp_sendv(fd, cur);
        guard sent > 0 else { return if sent < 0 { sent } else { -1 }; }
        let s = sent as i64;
        total_sent = if total_sent <= goose_core::I64_MAX - s { total_sent + s } else { goose_core::I64_MAX };
    }
    return min(total_sent, 0x7FFFFFFF) as i32;
}

// Sends an HTTP/1.1 response where the payload is provided as an IoVecArray of chunks,
// prepending wire headers zero-copy via tcp_sendv (WSASend / writev).
fn send_http1_response_iov<Res, B>(
    fd:           i64,
    res:          const Res&,
    server_name:  const u8[:],
    body_iov:     const core::IoVecArray&,
    wire_headers: B&,
) -> i32 {
    wire_headers.clear();
    let is_empty_status = rfc::is_empty_body_status(res.status_code);
    // Defense(h1-iov-framing): Rejects Transfer-Encoding/trailers and mismatched preset Content-Length
    // before emitting raw unchunked iovec bytes (RFC 9112 Section 6.3).
    if !is_empty_status && (server_internal::response_has_te_header(res) || res.trailers.entries.len > 0) {
        return -1;
    }
    let n = if is_empty_status { 0 } else { body_iov.iovec_count() };
    var iov_total: i64 = 0;
    for i in n {
        let chunk = body_iov.iovec_get(i);
        let clen = chunk.len;
        iov_total = if iov_total <= goose_core::I64_MAX - clen { iov_total + clen } else { goose_core::I64_MAX };
    }
    if !is_empty_status && http::has_header(res.headers, rfc::HEADER_CONTENT_LENGTH) {
        let cl_val, ok_cl = http::get_header(res.headers, rfc::HEADER_CONTENT_LENGTH).trim_lws().parse_u64_dec();
        guard ok_cl && cl_val == (iov_total as u64) else { return -1; }
    }
    guard server_internal::try_serialize_http1_headers(res, server_name, wire_headers, 0, iov_total) else {
        wire_headers.clear();
        return -1;
    }
    guard fd > 0 else { return 0; }
    var arr = core::new_iovec_array();
    arr.iovec_push(wire_headers[..]);
    var total_sent: i64 = 0;
    for i in n {
        let chunk = body_iov.iovec_get(i);
        if chunk.len > 0 {
            if arr.iovec_count() >= 16 {
                let sent = send_iovec_array_all(fd, arr);
                guard sent >= 0 else { return sent; }
                let s = sent as i64;
                total_sent = if total_sent <= goose_core::I64_MAX - s { total_sent + s } else { goose_core::I64_MAX };
                arr = core::new_iovec_array();
            }
            arr.iovec_push(chunk);
        }
    }
    if arr.iovec_count() > 0 {
        let sent = send_iovec_array_all(fd, arr);
        guard sent >= 0 else { return sent; }
        total_sent = goose_core::add_sat_i64(total_sent, sent);
    }
    return min(total_sent, 0x7FFFFFFF) as i32;
}

// Ends the response without emitting a body payload (RFC 9110 §9.3.2 / §15.4.5 & uWebSockets endWithoutBody pattern).
// Serializes headers with an optional reported Content-Length (e.g. for HEAD requests or 304 Not Modified).
// If `close_connection` is true, sets Connection: close.
fn try_end_without_body<Res, B>(
    res:                     Res&,
    server_name:             const u8[:],
    out_wire:                B&,
    reported_content_length: i64  = -1,
    close_connection:        bool = false,
) -> bool {
    if reported_content_length >= 0 {
        var len_buf: u8[..32] = [];
        reported_content_length.format_i64_dec(len_buf);
        http::set_header(res, "Content-Length", len_buf[..]);
    }
    if close_connection {
        http::set_header(res, "Connection", "close");
    }
    return server_internal::try_serialize_http1_headers(res, server_name, out_wire);
}

fn end_without_body<Res, B>(
    res:                     Res&,
    server_name:             const u8[:],
    out_wire:                B&,
    reported_content_length: i64  = -1,
    close_connection:        bool = false,
) {
    let _ = try_end_without_body(res, server_name, out_wire, reported_content_length, close_connection);
}

// Sends an HTTP/1.1 response without body directly over a socket descriptor
// (uWebSockets endWithoutBody socket pattern).
fn send_http1_end_without_body<Res, B>(
    fd:                      i64,
    res:                     Res&,
    server_name:             const u8[:],
    wire_headers:            B&,
    reported_content_length: i64  = -1,
    close_connection:        bool = false,
) -> i32 {
    wire_headers.clear();
    guard try_end_without_body(res, server_name, wire_headers, reported_content_length, close_connection) else {
        wire_headers.clear();
        return -1;
    }
    guard fd > 0 else { return 0; }
    return net::tcp_send(fd, wire_headers[..]);
}

checkfree fn is_h2_client_preface(raw_stream: const u8[:]) -> bool {
    return raw_stream.len >= 24 && raw_stream[..24] == rfc::H2_CLIENT_PREFACE[..];
}

// True while a short read is still a strict prefix of the 24-byte H2 preface.
// The preface contains "\r\n\r\n" at offset 14, so a sliced first TCP segment
// must not fall through to the HTTP/1.1 parser (found by Toxiproxy SlicerToxic).
checkfree fn is_partial_h2_client_preface(raw_stream: const u8[:]) -> bool {
    return raw_stream.len > 0 && raw_stream.len < 24 && raw_stream == rfc::H2_CLIENT_PREFACE[..raw_stream.len];
}

const MAX_SERVER_BODY_LIMIT: i64 = 10 * 1024 * 1024; // 10 MB payload limit

inline fn serialize_close_error<B>(
    status:        i32,
    server_name:   const u8[:],
    wire_out:      B&,
    header_policy: ServerHeaderPolicy,
) {
    let _ = server_internal::try_serialize_empty_close_response(
        status, server_name, wire_out, 0, header_policy,
    );
}

fn serialize_bad_request_error<B>(
    server_name:   const u8[:],
    wire_out:      B&,
    header_policy: ServerHeaderPolicy = ServerHeaderPolicy.Standard,
) {
    serialize_close_error(rfc::STATUS_BAD_REQUEST, server_name, wire_out, header_policy);
}

fn serialize_headers_too_large_error<B>(
    server_name:   const u8[:],
    wire_out:      B&,
    header_policy: ServerHeaderPolicy = ServerHeaderPolicy.Standard,
) {
    serialize_close_error(rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE, server_name, wire_out, header_policy);
}

fn serialize_content_too_large_error<B>(
    server_name:   const u8[:],
    wire_out:      B&,
    header_policy: ServerHeaderPolicy = ServerHeaderPolicy.Standard,
) {
    serialize_close_error(rfc::STATUS_CONTENT_TOO_LARGE, server_name, wire_out, header_policy);
}
