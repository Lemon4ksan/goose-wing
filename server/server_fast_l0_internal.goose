// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal fast L0 static GET path, header memoization, batching, and pipelined stream turns.
// ============================================================================
// Internal Fast L0 Static & Pipelined Turns (server/server_fast_l0_internal.goose)
// ----------------------------------------------------------------------------
//   is_noop_server_stage + can_try_fast_l0_static -> drain_fast_l0_static_stream
//     -> drain_fast_server_req_stream | drain_pipelined_stream_turns
//
// Usage:
//   let ok = server_internal::can_try_fast_l0_static(srv, stage);
//   let n = server_internal::drain_pipelined_stream_turns(srv, in_s, out, stage);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import rfc.h2;
import rfc.ws;
import http.headers;
import http.headers.chunked;
import http.request;
import http.response;
import http.compression_dict;
import http2.framing;
import net.tcp;
import net.proxy_protocol;
import net.accel;
import tls.session;
import tls.backend;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.topic_tree;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .pipeline;
import .pipeline_internal;
import .prof_hooks;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import .internal;
import .h1_codec;
import .h1_codec_internal;
import .h1_serialize_internal;
import .cork;
import .stream_consumer;
import .sni;
import .server;
import .reactor;
import .reactor_async_internal;
import .reactor_conn_internal;
import .reactor_io_internal;
import .reactor_accel_internal;
import .server_h1_internal;
import .server_transport_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace server_prof = wing_server_prof;
namespace wire = wing_wire;

inline fn is_noop_server_stage(stage: const wire::NoOpStage&) -> bool {
    return true;
}

inline fn is_noop_server_stage<Stage>(stage: const Stage&) -> bool {
    return false;
}

inline fn can_try_fast_l0_static<Stage>(server: const server::HttpServer&, stage: const Stage&) -> bool {
    guard server::allows_fast_l0_static(stage) && !server.omit_server_header && !server.omit_date_header else {
        return false;
    }
    guard server.server_name[..] == "goose-wing/1.0" || server.server_name[..] == "goose-wing" else {
        return false;
    }
    guard server.pipeline.router.l0_table.count > 0 && server.pipeline.router.static_payloads.len > 0 else {
        return false;
    }
    return !server.pipeline.enable_rate_limiter
        && !server.pipeline.enable_csrf_guard
        && !server.pipeline.enable_cors
        && server.pipeline.edge_filter.rules.len == 0
        && !server.pipeline.route_cache.is_valid
        && !server.pipeline.wire_pipeline.has_custom_order
        && server.pipeline.dpop_public_key.len == 0
        && server.pipeline.sig_public_key.len == 0
        && !server.pipeline.verify_request_digest;
}

// Validates a `Host` header slice, optionally memoizing the last valid value on `pipeline`.
inline fn validate_fast_host_slice(
    pipeline: server::ServerPipelineConfig&,
    host_val: const u8[:],
    memoize:  bool = false,
) -> bool {
    guard host_val.len > 0 else { return false; }
    if memoize && pipeline.has_valid_host && host_val == pipeline.last_valid_host[..] {
        return true;
    }
    guard validate_host_fast(host_val) else {
        return false;
    }
    if memoize && pipeline.last_valid_host.try_set(host_val) {
        pipeline.has_valid_host = true;
    }
    return true;
}

// Evaluates a known header inside a fast L0 static GET header block.
inline fn eval_fast_l0_known_header(
    server:    server::HttpServer&,
    known_id:  http::KnownHeaderId,
    hval:      const u8[:],
    has_host:  bool&,
    out_close: bool&,
) -> bool {
    return match known_id {
        Host => {
            guard !has_host
                && validate_fast_host_slice(server.pipeline, hval, server.enable_header_memoization) else {
                return false;
            }
            has_host = true;
            true
        },
        Connection => {
            if hval.len == 10 && hval.eq_ascii_fold("keep-alive") {
                return true;
            }
            if hval.contains_fold("close") {
                out_close = true;
                return true;
            }
            !hval.contains_fold("upgrade")
        },
        ContentLength => false,
        TransferEncoding => false,
        Upgrade => false,
        Expect => false,
        SecWebSocketKey => false,
        _ => true,
    };
}

// Scans a single HTTP/1.1 header line for a zero-body static GET request without allocating a `HeaderMap`.
//
// Example:
//   rest = "Host: localhost\r\n\r\n", cursor = 0
//   returns: true, cursor = 17, has_host = true
inline fn scan_fast_l0_static_header_line(
    server:    server::HttpServer&,
    rest:      const u8[:],
    cursor:    i64&,
    has_host:  bool&,
    out_close: bool&,
) -> bool {
    let cur = cursor;
    guard cur >= 0 && cur < rest.len else { return false; }
    let pair = scan_h1_header_pair(rest[cur..]);
    guard pair.ok && pair.name.len <= 256 && pair.val.len <= 4096 else { return false; }
    let known_id = http::identify_known_header(pair.name);
    guard eval_fast_l0_known_header(server, known_id, pair.val, has_host, out_close) else { return false; }
    cursor += pair.step;
    return true;
}

inline fn try_match_cached_l0_headers(
    server:    server::HttpServer&,
    rest:      const u8[:],
    out_close: bool&,
) -> bool {
    guard server.enable_header_memoization
        && server.fast_l0_last_headers.len > 0
        && rest == server.fast_l0_last_headers[..] else {
        return false;
    }
    if !server.pipeline.has_valid_host && server.fast_l0_last_host.len > 0 {
        let _ = server.pipeline.last_valid_host.try_set(server.fast_l0_last_host[..]);
        server.pipeline.has_valid_host = true;
    }
    out_close = server.fast_l0_last_close;
    return true;
}

inline fn record_cached_l0_headers(
    server:    server::HttpServer&,
    rest:      const u8[:],
    out_close: bool,
) {
    guard server.enable_header_memoization else { return; }
    if rest.len <= 256 && server.fast_l0_last_headers.try_set(rest) {
        let _ = server.fast_l0_last_host.try_set(server.pipeline.last_valid_host[..]);
        server.fast_l0_last_close = out_close;
    }
}

// Scans HTTP/1.1 request headers for a zero-body static GET request without allocating a `HeaderMap`.
//
// Example:
//   rest = "Host: localhost\r\nConnection: keep-alive\r\n\r\n"
//   returns: true, out_close = false
fn scan_fast_l0_static_headers(
    server:    server::HttpServer&,
    rest:      const u8[:],
    out_close: bool&,
) -> bool {
    if try_match_cached_l0_headers(server, rest, out_close) {
        return true;
    }
    var cursor:   i64  = 0;
    var has_host: bool = false;
    out_close = false;

    for _ in rest.len {
        guard cursor >= 0 && cursor < rest.len else { break; }
        let rem = rest[cursor..];
        if rem.len >= 2 && rem[0] == '\r' && rem[1] == '\n' {
            guard has_host && verify_headers_terminator_consumed(cursor, rest.len) else {
                return false;
            }
            record_cached_l0_headers(server, rest, out_close);
            return true;
        }
        guard scan_fast_l0_static_header_line(server, rest, cursor, has_host, out_close) else {
            return false;
        }
    }
    return false;
}

// Appends the status line, Server header, Date header, and pre-rendered static payload frame.
inline fn try_append_fast_l0_static_response<B>(
    server:      server::HttpServer&,
    sp:          const server::StaticRoutePayload&,
    now_sec:     i64,
    wants_close: bool,
    wire_out:    B&,
) -> bool {
    refresh_http_server_date(server, now_sec);
    let prefix = if server.server_name[..] == "goose-wing/1.0" {
        server.cached_date.fast_prefix_v1[..]
    } else {
        server.cached_date.fast_prefix[..]
    };
    let body_slice = if wants_close { sp.payload_close[..] } else { sp.payload_keep[..] };
    let need = goose_core::add_sat_i64(prefix.len, body_slice.len);
    guard wire_buf_avail(wire_out) >= need else { return false; }
    let saved_len = wire_out.len;
    if wire_buf_try_append(wire_out, prefix)
        && wire_buf_try_append(wire_out, body_slice) {
        return true;
    }
    wire_buf_rollback(wire_out, saved_len);
    return false;
}

inline fn is_valid_fast_static_path(path: const u8[:]) -> bool {
    guard path.len >= 1 && path.len <= 16 && path[0] == '/' else { return false; }
    for b in path {
        guard b >= 0x21 && b <= 0x7E && b != '?' && b != '#' else { return false; }
    }
    return true;
}

// Extracts the request path and header block start from a `GET <path> HTTP/1.1\r\n` request line.
//
// Example:
//   header_bytes = "GET /plaintext HTTP/1.1\r\nHost: a\r\n\r\n"
//   returns: "/plaintext", rest_offset = 25, ok = true
fn parse_fast_l0_get_request_line(header_bytes: const u8[:]) -> const u8[:], i64, bool {
    guard header_bytes.len >= 16 && goose_core::read_le_u32(header_bytes, 0) == rfc::METHOD_GET_U32 else {
        return "", 0, false;
    }
    let sp2 = swar_find_space(header_bytes, 4);
    guard sp2 >= 5 && sp2 <= 20 && sp2 + 11 <= header_bytes.len else { return "", 0, false; }
    guard goose_core::read_le_u64(header_bytes, sp2 + 1) == rfc::HTTP_VERSION_1_1_U64 else { return "", 0, false; }
    guard header_bytes[sp2 + 9] == '\r' && header_bytes[sp2 + 10] == '\n' else { return "", 0, false; }
    let path = header_bytes[4..sp2];
    guard is_valid_fast_static_path(path) else { return "", 0, false; }
    return path, sp2 + 11, true;
}

// Matches `path` in `server.pipeline.router.l0_table` and returns the static payload index if eligible.
inline fn match_fast_l0_static_payload(server: const server::HttpServer&, path: const u8[:]) -> i32 {
    let l0_slot = match_l0(path, 0, server.pipeline.router.l0_table);
    guard l0_slot >= 0 && l0_slot < server.pipeline.router.l0_table.pso_mask.len else { return -1; }
    let slot_idx = l0_slot as i64;
    let slot_pso = server.pipeline.router.l0_table.pso_mask[slot_idx] & server.pipeline.server_pso_capabilities;
    let heavy_pso = server::STAGE_EGRESS_ALL | server::STAGE_INGRESS_AUTH_JWT | server::STAGE_INGRESS_ROUTE_RATELIMIT;
    guard (slot_pso & heavy_pso) == 0 else { return -1; }
    let handler_id = server.pipeline.router.l0_table.handler_id[slot_idx];
    return find_static_payload_index(server.pipeline.router, handler_id);
}

// Attempts to serve a single HTTP/1.1 static GET request from the L0 register table
// without allocating `Request` or `Response`.
//
// Example:
//   stream = "GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: true, out_consumed = 44, out_close = false
fn try_fast_l0_static_turn<B>(
    server:       server::HttpServer&,
    stream:       const u8[:],
    hdr_end:      i64,
    now_sec:      i64,
    wire_out:     B&,
    out_consumed: i64&,
    out_close:    bool&,
    out_sp_idx:   i32&,
) -> bool {
    let hdr_limit = if server.max_header_bytes > 0 { min(8192, server.max_header_bytes) } else { 8192 };
    guard hdr_end >= 14 && hdr_end <= stream.len - 4 && hdr_end + 4 <= hdr_limit else { return false; }
    let header_end_idx = hdr_end + 4;

    let header_bytes = stream[..header_end_idx];
    let path, rest_offset, ok_line = parse_fast_l0_get_request_line(header_bytes);
    guard ok_line && rest_offset >= 0 && rest_offset <= header_bytes.len else { return false; }

    let sp_idx = match_fast_l0_static_payload(server, path);
    guard sp_idx >= 0 else { return false; }

    guard scan_fast_l0_static_headers(server, header_bytes[rest_offset..], out_close) else {
        return false;
    }

    let payloads = server.pipeline.router.static_payloads[..];
    let sp_i = sp_idx as i64;
    guard sp_i >= 0 && sp_i < payloads.len else { return false; }
    let sp .= payloads[sp_i];
    guard try_append_fast_l0_static_response(
        server,
        sp,
        now_sec,
        out_close,
        wire_out,
    ) else {
        return false;
    }
    if server.allow_shutdown_route && path == "/shutdown" {
        server.is_running = false;
    }
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    out_consumed = header_end_idx;
    out_sp_idx = sp_idx;
    return true;
}

// Batches consecutive identical pipelined L0 static GET requests already in `stream_in` into `wire_out`
// when Keep-Alive header memoization (`server.enable_header_memoization`) is explicitly enabled.
fn drain_identical_l0_pipelined_batch<B>(
    server:         server::HttpServer&,
    prev_req:       const u8[:],
    sp_idx:         i32,
    fast_close:     bool,
    stream_in:      const u8[:],
    wire_out:       B&,
    total_handled:  i64&,
    total_consumed: i64&,
) -> const u8[:] {
    var stream = stream_in;
    let step = prev_req.len;
    guard server.enable_header_memoization
        && !fast_close
        && step > 0
        && sp_idx >= 0
        && server.is_running else {
        return stream;
    }
    let sp_i64 = sp_idx as i64;
    let payloads = server.pipeline.router.static_payloads[..];
    guard sp_i64 >= 0 && sp_i64 < payloads.len else { return stream; }
    let sp = &payloads[sp_i64];
    let payload_keep = sp.payload_keep[..];
    let frame_need = goose_core::add_sat_i64(
        server.cached_date.fast_prefix.len,
        payload_keep.len,
    );
    var batch: i64 = 0;
    while stream.len >= step
        && wire_buf_avail(wire_out) >= frame_need
        && wire_buf_pipeline_can_continue(wire_out, total_handled + batch) {
        guard stream[..step] == prev_req else { break; }
        let saved_len = wire_out.len;
        if !wire_buf_try_append(wire_out, server.cached_date.fast_prefix[..])
            || !wire_buf_try_append(wire_out, payload_keep) {
            wire_buf_rollback(wire_out, saved_len);
            break;
        }
        batch += 1;
        stream = stream[step..];
    }
    if batch > 0 {
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, batch as u64);
        total_handled = goose_core::add_sat_i64(total_handled, batch);
        total_consumed = goose_core::add_sat_i64(total_consumed, batch * step);
    }
    return stream;
}

// Runs the zero-allocation L0 static GET fast loop over `stream_in`, returning `(rem_stream, done)`.
//
// Example:
//   stream_in = "GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: "", done = true, total_handled = 1
inline fn is_incomplete_l0_prefix(server: const server::HttpServer&, stream: const u8[:]) -> bool {
    let hdr_limit = if server.max_header_bytes > 0 { min(8192, server.max_header_bytes) } else { 8192 };
    return stream.len <= hdr_limit && is_possible_http_method_prefix(stream);
}

// Checks whether `stream` starts with a short `GET /...` prefix eligible for L0 routing
// before scanning the full header block for `\r\n\r\n`.
//
// Example:
//   stream = "GET /api/v1/users/1001 HTTP/1.1\r\nHost: x\r\n\r\n"
//   returns: false
inline fn has_fast_l0_get_prefix(stream: const u8[:]) -> bool {
    guard stream.len >= 21 else { return true; }
    guard goose_core::read_le_u32(stream, 0) == rfc::METHOD_GET_U32 && stream[4] == '/' else { return false; }
    let sp2 = swar_find_space(stream, 4);
    return sp2 >= 5 && sp2 <= 20;
}

inline fn try_fast_server_req_enabled<Stage>(server: const server::HttpServer&, stage: const Stage&) -> bool {
    guard server::allows_fast_server_req(stage) else { return false; }
    return !server.pipeline.enable_rate_limiter
        && !server.pipeline.enable_csrf_guard
        && !server.pipeline.enable_cors
        && server.pipeline.edge_filter.rules.len == 0
        && !server.pipeline.route_cache.is_valid
        && !server.pipeline.wire_pipeline.has_custom_order
        && server.pipeline.dpop_public_key.len == 0
        && server.pipeline.sig_public_key.len == 0
        && !server.pipeline.verify_request_digest;
}

// Finds the first header value matching `name` (ASCII case-insensitive) inside raw `Name: Val\r\n...\r\n\r\n` bytes.
//
// Example:
//   raw_headers = "Host: a\r\nX-Foo: bar\r\n\r\n", name = "x-foo" -> "bar"
fn find_raw_h1_header(raw_headers: const u8[:], name: const u8[:]) -> const u8[:] {
    var cursor: i64 = 0;
    for _ in raw_headers.len {
        guard cursor >= 0 && cursor < raw_headers.len else { break; }
        if cursor + 2 <= raw_headers.len && raw_headers[cursor] == '\r' && raw_headers[cursor + 1] == '\n' {
            break;
        }
        let pair = scan_h1_header_pair(raw_headers[cursor..]);
        guard pair.ok else { break; }
        if pair.name.eq_ascii_fold(name) {
            return pair.val;
        }
        cursor += pair.step;
    }
    return "";
}

inline fn split_target_path_query(target: const u8[:]) -> const u8[:], const u8[:] {
    let q = target.index_of_byte('?');
    if q >= 0 && q < target.len {
        return target[..q], target[(q + 1)..];
    }
    return target, "";
}

// Parses a fast-path request line without allocating `http::Request`.
//
// Example:
//   line = "GET /users/42?a=1 HTTP/1.1" -> method="GET", target="/users/42?a=1", is_http10=false, ok=true
fn parse_fast_req_line_view(line: const u8[:]) -> const u8[:], const u8[:], bool, bool {
    let n = line.len;
    guard n >= 12 && line[0] != ' ' && line[0] != '\t' else { return "", "", false, false; }
    // Verify trailing " HTTP/1.x" in O(1) instead of scanning for the second space.
    let sp2 = n - 9;
    guard line[sp2] == ' ' else { return "", "", false, false; }
    let ver = goose_core::read_le_u64(line, n - 8);
    guard ver == rfc::HTTP_VERSION_1_1_U64 || ver == rfc::HTTP_VERSION_1_0_U64 else {
        return "", "", false, false;
    }
    var sp1: i64 = -1;
    var method = line[..0];
    if goose_core::read_le_u32(line, 0) == rfc::METHOD_GET_U32 {
        sp1 = 3;
        method = line[..3];
    } else if line[0] == 'P' && line[1] == 'O' && line[2] == 'S' && line[3] == 'T' && line[4] == ' ' {
        sp1 = 4;
        method = line[..4];
    } else {
        sp1 = swar_find_space(line, 0);
        guard sp1 > 0 && sp1 <= 16 && sp1 < sp2 else { return "", "", false, false; }
        method = line[..sp1];
        guard http::is_valid_header_name(method) && method != "CONNECT" else { return "", "", false, false; }
    }
    let p_lo = sp1 + 1;
    guard sp2 > p_lo else { return "", "", false, false; }
    let target = line[p_lo..sp2];
    guard target.len > 0 && target.len <= 2048 && target[0] == '/' &&
        validate_request_target_chars(target) else { return "", "", false, false; }
    return method, target, ver == rfc::HTTP_VERSION_1_0_U64, true;
}

inline fn eval_fast_dyn_known_header(
    server:        server::HttpServer&,
    known_id:      http::KnownHeaderId,
    val:           const u8[:],
    tracker:       http::HeaderPresenceTracker&,
    hdr_idx:       i16,
    is_host:       bool&,
    out_close:     bool&,
    out_chunked:   bool&,
    saw_conn_keep: bool&,
) -> bool {
    guard http::track_known_header_presence(tracker, known_id, val, hdr_idx) else { return false; }
    if known_id == http::KnownHeaderId.Host {
        guard validate_fast_host_slice(server.pipeline, val, server.enable_header_memoization) else {
            return false;
        }
        is_host = true;
        return true;
    }
    if known_id == http::KnownHeaderId.Connection {
        if val.len == 10 && val.eq_ascii_fold("keep-alive") {
            saw_conn_keep = true;
            return true;
        }
        if http::header_has_token(val, "close") { out_close = true; return true; }
        if http::header_has_token(val, "keep-alive") { saw_conn_keep = true; }
        return !http::header_has_token(val, "upgrade");
    }
    if known_id == http::KnownHeaderId.TransferEncoding {
        guard !out_chunked && val.eq_ascii_fold("chunked") else { return false; }
        out_chunked = true;
        return true;
    }
    return known_id != http::KnownHeaderId.Upgrade
        && known_id != http::KnownHeaderId.Expect
        && known_id != http::KnownHeaderId.SecWebSocketKey;
}

// Parses a single-chunk Transfer-Encoding: chunked body (`<hex>\r\n<data>\r\n0\r\n\r\n`) without allocating.
// Returns `(data_start, data_end, total_consumed, ok)`; returns `false` for multi-chunk, extensions, or trailers.
//
// Example:
//   buf = "2\r\nhi\r\n0\r\n\r\n", max_body = 1024
//   returns: data_start = 3, data_end = 5, total_consumed = 12, ok = true
fn parse_fast_single_chunk(buf: const u8[:], max_body: i64) -> i64, i64, i64, bool {
    var i:      i64 = 0;
    var sz:     i64 = 0;
    var digits: i32 = 0;
    while i < buf.len {
        let ch = buf[i];
        if ch >= '0' && ch <= '9' {
            sz = (sz << 4) | (ch - '0');
        } else if ch >= 'a' && ch <= 'f' {
            sz = (sz << 4) | (ch - 'a' + 10);
        } else if ch >= 'A' && ch <= 'F' {
            sz = (sz << 4) | (ch - 'A' + 10);
        } else {
            break;
        }
        digits += 1;
        guard digits <= 8 && sz <= max_body else { return 0, 0, 0, false; }
        i += 1;
    }
    guard digits > 0 && i + 1 < buf.len && buf[i] == '\r' && buf[i + 1] == '\n' else {
        return 0, 0, 0, false;
    }
    let data_start = i + 2;
    if sz == 0 {
        guard data_start + 1 < buf.len && buf[data_start] == '\r' && buf[data_start + 1] == '\n' else {
            return 0, 0, 0, false;
        }
        return 0, 0, data_start + 2, true;
    }
    let data_end = data_start + sz;
    let total_end = data_end + 7;
    guard data_end >= 0 && data_end >= data_start && data_end <= total_end && total_end <= buf.len else {
        return 0, 0, 0, false;
    }
    guard buf[data_end..total_end] == "\r\n0\r\n\r\n" else {
        return 0, 0, 0, false;
    }
    return data_start, data_end, total_end, true;
}

inline fn record_fast_dyn_host_cache(
    server:     server::HttpServer&,
    rest:       const u8[:],
    host_slice: const u8[:],
    out_close:  bool,
) {
    guard host_slice.len > 0 && server.pipeline.last_valid_host.try_set(host_slice) else {
        return;
    }
    server.pipeline.has_valid_host = true;
    record_cached_l0_headers(server, rest, out_close);
}

// Scans HTTP/1.x headers for `ServerReqView` enforcing RFC 9112 Host, CL/TE smuggling, Upgrade, and Expect checks.
//
// Example:
//   rest = "Host: a\r\nContent-Length: 2\r\n\r\n" -> ok=true, host="a", cl=2, close=false
fn scan_fast_dyn_headers(
    server:      server::HttpServer&,
    rest:        const u8[:],
    is_http10:   bool,
    out_cl:      i64&,
    out_close:   bool&,
    out_chunked: bool&,
) -> const u8[:], bool {
    if !is_http10 && try_match_cached_l0_headers(server, rest, out_close) {
        out_cl = 0;
        out_chunked = false;
        return server.fast_l0_last_host[..], true;
    }
    var cursor:  i64 = 0;
    var hdr_idx: i16 = 0;
    var tracker = http::HeaderPresenceTracker { .. };
    var saw_conn_keep = false;
    var host_slice = rest[0..0];
    out_close = false;
    out_chunked = false;
    for _ in rest.len {
        guard cursor >= 0 && cursor < rest.len else { return "", false; }
        if cursor + 2 <= rest.len && rest[cursor] == '\r' && rest[cursor + 1] == '\n' {
            guard verify_headers_terminator_consumed(cursor, rest.len) else { return "", false; }
            let has_host = (tracker.mask & http::HDR_PRESENCE_HOST) != 0;
            guard (is_http10 || has_host) && !has_smuggling_conflict(tracker.mask) &&
                !(is_http10 && out_chunked) else { return "", false; }
            let has_cl = (tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
            out_cl = if has_cl { tracker.parsed_cl } else { 0 };
            if is_http10 && !saw_conn_keep { out_close = true; }
            if !is_http10 && !has_cl && !out_chunked && server.enable_header_memoization {
                record_fast_dyn_host_cache(server, rest, host_slice, out_close);
            }
            return host_slice, true;
        }
        let pair = scan_h1_header_pair(rest[cursor..]);
        guard pair.ok && pair.name.len <= 256 && pair.val.len <= 4096 else { return "", false; }
        let known_id = http::identify_known_header(pair.name);
        var is_host = false;
        guard eval_fast_dyn_known_header(
            server, known_id, pair.val, tracker, hdr_idx, is_host, out_close, out_chunked, saw_conn_keep,
        ) else { return "", false; }
        if is_host { host_slice = pair.val; }
        if hdr_idx < 32767 { hdr_idx += 1; }
        cursor += pair.step;
    }
    return "", false;
}

inline fn known_static_ct_line(ct: const u8[:]) -> const u8[:] {
    if ct.len == 0 { return ""; }
    if ct == rfc::MIME_TEXT_PLAIN { return rfc::HTTP1_CT_TEXT_PLAIN; }
    if ct == rfc::MIME_APPLICATION_JSON { return rfc::HTTP1_CT_APP_JSON; }
    if ct == "text/html" { return "Content-Type: text/html\r\n"; }
    if ct == "application/octet-stream" { return "Content-Type: application/octet-stream\r\n"; }
    return "";
}

inline fn try_append_fast_reply_wire<B>(
    server:      server::HttpServer&,
    reply:       const server::ServerReply&,
    method:      const u8[:],
    wants_close: bool,
    now_sec:     i64,
    wire_out:    B&,
) -> bool {
    let ct_line = known_static_ct_line(reply.content_type);
    // Defense(FastReplyPrevalidate): Validate fallible reply fields before emitting any bytes,
    // because wire_buf_rollback is a no-op for grow-only `u8[>..]` output buffers.
    if reply.content_type.len > 0 && ct_line.len == 0 {
        guard goose_core::swar_find_ctl(reply.content_type) == reply.content_type.len &&
            !reply.content_type.contains_byte(0x7F) else {
            return false;
        }
    }
    let policy = resolve_server_header_policy(server);
    if !server.omit_date_header {
        update_server_cached_date(server.cached_date, now_sec);
    }
    let omit_both = policy == server::ServerHeaderPolicy.OmitBoth;
    let conn_line = if wants_close {
        "Connection: close\r\n\r\n"
    } else if omit_both {
        "\r\n"
    } else {
        rfc::HTTP1_CONN_KEEP_ALIVE
    };
    let emit_body = method != "HEAD" && !rfc::is_empty_body_status(reply.status_code) && reply.body.len > 0;
    if reply.status_code == 200 && reply.extra_headers.len == 0 && (reply.content_type.len == 0 || ct_line.len > 0) {
        if omit_both {
            let saved_len = wire_out.len;
            guard try_serialize_fast_200_hdr_block(
                "HTTP/1.1 200 OK\r\n", reply.body.len, ct_line, conn_line, wire_out,
            ) else {
                wire_buf_rollback(wire_out, saved_len);
                return false;
            }
            if emit_body && !wire_buf_try_append(wire_out, reply.body) {
                wire_buf_rollback(wire_out, saved_len);
                return false;
            }
            return true;
        }
        if policy == server::ServerHeaderPolicy.Standard
            && (server.server_name[..] == "goose-wing" || server.server_name[..] == "goose-wing/1.0") {
            let pref = if server.server_name[..] == "goose-wing" {
                server.cached_date.fast_prefix[..]
            } else {
                server.cached_date.fast_prefix_v1[..]
            };
            let saved_len = wire_out.len;
            guard try_serialize_fast_200_hdr_block(pref, reply.body.len, ct_line, conn_line, wire_out) else {
                wire_buf_rollback(wire_out, saved_len);
                return false;
            }
            if emit_body && !wire_buf_try_append(wire_out, reply.body) {
                wire_buf_rollback(wire_out, saved_len);
                return false;
            }
            return true;
        }
    }
    let saved_len = wire_out.len;
    var committed = false;
    defer if !committed { wire_buf_rollback(wire_out, saved_len); };
    let ct_bit: u16 = if reply.content_type.len > 0 { http::RES_PRESENCE_CONTENT_TYPE } else { 0 };
    let mask:   u16 = http::RES_PRESENCE_CONNECTION | ct_bit;
    guard try_serialize_http1_status_and_meta(
        reply.status_code, server.server_name[..], server.cached_date, mask, policy, wire_out,
    ) else { return false; }
    let is_empty = rfc::is_empty_body_status(reply.status_code);
    if !is_empty && !try_serialize_content_length_header(reply.body.len, wire_out) {
        return false;
    }
    if reply.content_type.len > 0 {
        let ok_ct = if ct_line.len > 0 {
            wire_buf_try_append(wire_out, ct_line)
        } else {
            wire_buf_try_append(wire_out, "Content-Type: ") &&
                wire_buf_try_append(wire_out, reply.content_type) &&
                wire_buf_try_append(wire_out, "\r\n")
        };
        guard ok_ct else { return false; }
    }
    if reply.extra_headers.len > 0 && !wire_buf_try_append(wire_out, reply.extra_headers[..]) {
        return false;
    }
    guard wire_buf_try_append(wire_out, conn_line) else { return false; }
    if emit_body && !wire_buf_try_append(wire_out, reply.body) {
        return false;
    }
    committed = true;
    return true;
}

inline fn match_fast_req_route(
    router: const server::RadixRouter&,
    method: const u8[:],
    path:   const u8[:],
    params: http::ZeroAllocParams&,
) -> i32, u64, bool {
    let m_id = find_router_method_tree_index(router, method);
    if m_id >= 0 && m_id < 8 && path.len <= 16 {
        let l0_slot = match_l0(path, m_id as u8, router.l0_table);
        if l0_slot >= 0 && l0_slot < router.l0_table.handler_id.len &&
            l0_slot < router.l0_table.pso_mask.len {
            return router.l0_table.handler_id[l0_slot as i64], router.l0_table.pso_mask[l0_slot as i64], true;
        }
    }
    let mr = server::match_route(router, method, path, params);
    var out_id: i32 = -1;
    var out_pso = 0 as u64;
    var found = false;
    match mr {
        Found f => {
            out_id = f.handler_id;
            out_pso = f.pso_mask;
            found = true;
        },
        _ => {},
    };
    return out_id, out_pso, found;
}

// FastTurnStatus reports whether the L0 HTTP/1.1 fast path (`try_fast_server_req_turn`)
// handled a request directly or requires fallback to the full parser/pipeline.
enum FastTurnStatus {
    // Request did not satisfy fast-path preconditions; run full HTTP/1.1 parsing.
    Fallback,
    // Fast path parsed, routed, and serialized the response into `wire_out`.
    Handled,
    // Handler ran, but serializing its response into `wire_out` failed; a fallback 500 response
    // was written if it fit (otherwise `ReplyOverflow` is returned).
    ReplyError,
    // Response could not fit into `wire_out` (buffer overflow).
    ReplyOverflow,
}

fn try_fast_server_req_turn<Stage, B>(
    server:       server::HttpServer&,
    stream:       const u8[:],
    hdr_end:      i64,
    now_sec:      i64,
    wire_out:     B&,
    stage:        Stage&,
    out_consumed: i64&,
    out_close:    bool&,
) -> FastTurnStatus {
    let hdr_limit = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
    guard hdr_end >= 12 && hdr_end <= stream.len - 4 && hdr_end + 4 <= hdr_limit else {
        return FastTurnStatus.Fallback;
    }
    let head_end = hdr_end + 4;
    let header_bytes = stream[..head_end];
    let line_end = goose_core::find_crlf(header_bytes);
    let hdr_off = line_end + 2;
    guard line_end > 0 && line_end <= header_bytes.len &&
        hdr_off >= 2 && hdr_off <= header_bytes.len else {
        return FastTurnStatus.Fallback;
    }
    let method, target, is_http10, ok_line = parse_fast_req_line_view(header_bytes[..line_end]);
    guard ok_line && (server.allow_trace || method.len != 5 || method != "TRACE") else {
        return FastTurnStatus.Fallback;
    }
    var cl_len: i64 = 0;
    var hdr_close = false;
    var is_chunked = false;
    let host, ok_hdrs = scan_fast_dyn_headers(
        server, header_bytes[hdr_off..], is_http10, cl_len, hdr_close, is_chunked,
    );
    guard ok_hdrs else {
        return FastTurnStatus.Fallback;
    }
    let body_cap = if server.max_body_bytes >= 0 { server.max_body_bytes } else { server::MAX_SERVER_BODY_LIMIT };
    var body_start = head_end;
    var body_end = head_end;
    var total_end = head_end;
    if is_chunked {
        let ds, de, chunk_tot, ok_ch = parse_fast_single_chunk(stream[head_end..], body_cap);
        guard ok_ch else { return FastTurnStatus.Fallback; }
        body_start = head_end + ds;
        body_end = head_end + de;
        total_end = head_end + chunk_tot;
    } else {
        total_end = goose_core::add_sat_i64(head_end, cl_len);
        guard cl_len >= 0 && cl_len <= body_cap && total_end >= head_end && total_end <= stream.len else {
            return FastTurnStatus.Fallback;
        }
        body_end = total_end;
    }
    let path, raw_query = split_target_path_query(target);
    guard body_start >= 0 && body_start <= body_end && body_end <= stream.len else {
        return FastTurnStatus.Fallback;
    }
    var view = server::ServerReqView {
        method:      method,
        target:      target,
        path:        path,
        raw_query:   raw_query,
        raw_headers: header_bytes[hdr_off..],
        host:        host,
        body:        stream[body_start..body_end],
        is_http10:   is_http10,
        wants_close: hdr_close,
        now_sec:     now_sec,
        ..
    };
    let handler_id, pso_mask, matched = match_fast_req_route(server.pipeline.router, method, path, view.params);
    if matched {
        // Defense(FastHookJwtGate): Fall back to the full pipeline when the route requires JWT auth.
        guard (pso_mask & server::STAGE_INGRESS_AUTH_JWT) == 0 else {
            return FastTurnStatus.Fallback;
        }
        view.handler_id = handler_id;
    }
    var reply = server::ServerReply { close: hdr_close, .. };
    guard server::on_server_fast_request(stage, view, reply) else { return FastTurnStatus.Fallback; }
    if server.allow_shutdown_route && path == "/shutdown" && reply.status_code == rfc::STATUS_OK {
        server.is_running = false;
    }
    let stop_now = !server.is_running || (server.honor_shutdown_flag && net::shutdown_requested());
    if stop_now { server.is_running = false; }
    let wants_close = hdr_close || reply.close || stop_now;
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    out_consumed = total_end;
    guard try_append_fast_reply_wire(server, reply, method, wants_close, now_sec, wire_out) else {
        let ok_err = try_serialize_empty_close_response(
            rfc::STATUS_INTERNAL_SERVER_ERROR,
            server.server_name[..],
            wire_out,
            now_sec,
            resolve_server_header_policy(server),
        );
        out_close = true;
        return if ok_err { FastTurnStatus.ReplyError } else { FastTurnStatus.ReplyOverflow };
    }
    out_close = wants_close;
    return FastTurnStatus.Handled;
}

// Runs the zero-copy `ServerReqView`/`ServerReply` fast loop over `stream_in`.
//
// Example:
//   stream_in = "GET /dyn HTTP/1.1\r\nHost: a\r\n\r\n" -> done=true, total_handled=1
fn drain_fast_server_req_stream<Stage, B>(
    server:           server::HttpServer&,
    stream_in:        const u8[:],
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    total_handled:    i64&,
    total_consumed:   i64&,
    conn_wants_close: bool&,
    first_hdr_end:    i64 = -1,
) -> const u8[:], bool, bool {
    var stream = stream_in;
    var hint_hdr = first_hdr_end;
    let now_sec = nanos_to_http_date_sec(now_ns);
    while stream.len > 0 {
        guard wire_buf_pipeline_can_continue(wire_out, total_handled) else { return stream, true, false; }
        var crlf_skip: i64 = 0;
        stream = strip_pipelined_crlf(stream, crlf_skip);
        total_consumed += crlf_skip;
        if crlf_skip > 0 { hint_hdr = -1; }
        if stream.len == 0 { return stream, true, false; }
        let hdr_end = if hint_hdr >= 0 { hint_hdr } else { goose_core::fast_find_crlfcrlf(stream) };
        hint_hdr = -1;
        if hdr_end < 0 { return stream, is_incomplete_l0_prefix(server, stream), false; }
        var step: i64 = 0;
        var close = false;
        let status = try_fast_server_req_turn(server, stream, hdr_end, now_sec, wire_out, stage, step, close);
        guard status != FastTurnStatus.Fallback else {
            return stream, false, false;
        }
        let st = step;
        guard st > 0 && st <= stream.len else { return stream, true, false; }
        total_handled += 1;
        total_consumed += st;
        stream = stream[st..];
        if close || status == FastTurnStatus.ReplyError || status == FastTurnStatus.ReplyOverflow {
            conn_wants_close = true;
            let ovf = status == FastTurnStatus.ReplyOverflow;
            return stream, !ovf, ovf;
        }
    }
    return stream, true, false;
}

fn drain_fast_l0_static_stream<B>(
    server:           server::HttpServer&,
    stream_in:        const u8[:],
    now_ns:           u64,
    wire_out:         B&,
    total_handled:    i64&,
    total_consumed:   i64&,
    conn_wants_close: bool&,
    first_hdr_end:    i64 = -1,
) -> const u8[:], bool {
    var stream = stream_in;
    var hint_hdr = first_hdr_end;
    let now_sec = nanos_to_http_date_sec(now_ns);
    while stream.len > 0 {
        guard wire_buf_pipeline_can_continue(wire_out, total_handled) else {
            return stream, true;
        }
        var crlf_skip: i64 = 0;
        stream = strip_pipelined_crlf(stream, crlf_skip);
        total_consumed += crlf_skip;
        if crlf_skip > 0 { hint_hdr = -1; }
        if stream.len == 0 {
            return stream, true;
        }
        guard has_fast_l0_get_prefix(stream) else {
            return stream, false;
        }
        let hdr_end = if hint_hdr >= 0 {
            hint_hdr
        } else {
            let _pf = server_prof::lit_prof_enter("http1.framing");
            let found = goose_core::fast_find_crlfcrlf(stream);
            server_prof::lit_prof_leave(_pf);
            found
        };
        hint_hdr = -1;
        if hdr_end < 0 {
            return stream, is_incomplete_l0_prefix(server, stream);
        }
        var fast_step:  i64  = 0;
        var fast_close: bool = false;
        var sp_idx:     i32  = -1;
        let _pl0 = server_prof::lit_prof_enter("http1.l0_turn");
        let ok_l0 = try_fast_l0_static_turn(server, stream, hdr_end, now_sec, wire_out, fast_step, fast_close, sp_idx);
        server_prof::lit_prof_leave(_pl0);
        let step = fast_step;
        guard ok_l0 && step > 0 && step <= stream.len else {
            return stream, false;
        }
        let prev_req = stream[..step];
        let next_stream = stream[step..];
        total_handled += 1;
        total_consumed += step;
        stream = drain_identical_l0_pipelined_batch(
            server, prev_req, sp_idx, fast_close, next_stream, wire_out, total_handled, total_consumed,
        );
        if fast_close {
            conn_wants_close = true;
            return stream, true;
        }
    }
    return stream, true;
}

// StreamTurnResult classifies one iteration of the HTTP/1.1 pipelined stream loop in
// `server/server_fast_l0_internal.goose`.
enum StreamTurnResult {
    // One request succeeded; advance `rem` and continue checking for pipelined requests.
    Continue,
    // Turn finished cleanly but no further pipelined requests should run (e.g., upgrade
    // or close requested).
    Stop,
    // Parse failure or unrecoverable overflow; error response emitted if applicable and
    // connection should close.
    ParseFail,
    // Incomplete HTTP request prefix; keep unread bytes buffered and wait for more data.
    KeepStreamFail,
}

inline fn classify_h1_stream_parse_failure<B>(
    server:   const server::HttpServer&,
    parse_st: server::H1WireParseStatus,
    stream:   const u8[:],
    wire_out: B&,
) -> StreamTurnResult {
    if parse_st == server::H1WireParseStatus.Incomplete && is_possible_http_method_prefix(stream) {
        return StreamTurnResult.KeepStreamFail;
    }
    emit_h1_parse_status_error(server, parse_st, wire_out);
    return StreamTurnResult.ParseFail;
}

inline fn finish_stream_ws_attempt<B>(
    server:           const server::HttpServer&,
    ws_att:           WsUpgradeAttempt,
    consumed:         i64,
    total_handled:    i64&,
    total_consumed:   i64&,
    conn_wants_close: bool&,
    wire_out:         B&,
) -> StreamTurnResult {
    conn_wants_close = true;
    total_consumed = goose_core::add_sat_i64(total_consumed, consumed);
    if ws_att == WsUpgradeAttempt.Overflow {
        if total_handled == 0 {
            serialize_overflow_error_if_empty(server, wire_out);
        }
        return StreamTurnResult.ParseFail;
    }
    total_handled = goose_core::add_sat_i64(total_handled, 1);
    return StreamTurnResult.Stop;
}

struct StreamTurnMeta {
    client_ip:        const u8[:]         = "",
    wire_in_len:      i64                 = 0,
    saved_consumed:   i64                 = 0,
    now_ns:           u64                 = 0,
    tls_sni:          const u8[:]         = "",
    already_sent_100: bool                = false,
    transport:        H1TransportSecurity = H1TransportSecurity.Plaintext,
}

struct StreamTurnState {
    total_handled:    i64                = 0,
    total_consumed:   i64                = 0,
    conn_wants_close: bool               = false,
    ws_handoff:       H1WsUpgradeHandoff = H1WsUpgradeHandoff { .. },
}

fn dispatch_parsed_stream_turn<Stage, B>(
    server:   server::HttpServer&,
    consumed: i64,
    req:      http::Request&,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
    meta:     const StreamTurnMeta&,
    turn:     StreamTurnState&,
) -> StreamTurnResult, i64, H1WsUpgradeHandoff {
    let empty_ws = H1WsUpgradeHandoff { .. };
    let sni_mismatch, sni_ok = try_reject_sni_host_mismatch(
        server, meta.tls_sni, req, wire_out, meta.transport,
    );
    if sni_mismatch {
        turn.conn_wants_close = true;
        turn.total_consumed = goose_core::add_sat_i64(turn.total_consumed, consumed);
        guard sni_ok else {
            if turn.total_handled == 0 {
                serialize_overflow_error_if_empty(server, wire_out);
            }
            return StreamTurnResult.ParseFail, consumed, empty_ws;
        }
        turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
        return StreamTurnResult.Stop, consumed, empty_ws;
    }

    let ws_att, ws_h = try_handle_pipelined_websocket_with_stage(server, req, meta.now_ns, res, wire_out, stage);
    if ws_att != WsUpgradeAttempt.None {
        return finish_stream_ws_attempt(
            server, ws_att, consumed, turn.total_handled, turn.total_consumed, turn.conn_wants_close, wire_out,
        ), consumed, ws_h;
    }

    let wants_close, ok_ser = dispatch_pipelined_request(
        server, meta.client_ip, req, res, meta.now_ns, wire_out, stage,
        meta.tls_sni, meta.already_sent_100, meta.transport,
    );
    guard ok_ser else {
        turn.total_consumed = goose_core::add_sat_i64(turn.total_consumed, consumed);
        turn.conn_wants_close = true;
        if turn.total_handled == 0 {
            serialize_overflow_error_if_empty(server, wire_out);
        }
        return StreamTurnResult.ParseFail, consumed, empty_ws;
    }
    turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
    turn.total_consumed = goose_core::add_sat_i64(turn.total_consumed, consumed);

    if wants_close || req.method[..] == "CONNECT" {
        turn.conn_wants_close = true;
        if req.method[..] == "CONNECT" { turn.total_consumed = meta.wire_in_len; }
        return StreamTurnResult.Stop, consumed, empty_ws;
    }

    return StreamTurnResult.Continue, consumed, empty_ws;
}

fn process_pipelined_stream_turn<Stage, B>(
    server:   server::HttpServer&,
    stream:   const u8[:],
    req:      http::Request&,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
    meta:     const StreamTurnMeta&,
    turn:     StreamTurnState&,
) -> StreamTurnResult, i64 {
    guard wire_buf_pipeline_can_continue(wire_out, turn.total_handled) && wire_buf_avail(wire_out) >= 256 else {
        return StreamTurnResult.Stop, 0;
    }

    server::reset_server_request_fast(req);
    req.is_https = meta.transport == H1TransportSecurity.Tls;
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        stream, req, server.max_header_bytes, server.max_body_bytes,
    );
    guard parse_st == server::H1WireParseStatus.Ok && consumed > 0 else {
        return classify_h1_stream_parse_failure(server, parse_st, stream, wire_out), 0;
    }
    let turn_res, step_consumed, _ = dispatch_parsed_stream_turn(
        server, consumed, req, res, wire_out, stage, meta, turn,
    );
    return turn_res, step_consumed;
}

fn drain_pipelined_stream_turns<Stage, B>(
    server:    server::HttpServer&,
    stream_in: const u8[:],
    req:       http::Request&,
    res:       http::Response&,
    wire_out:  B&,
    stage:     Stage&,
    meta:      const StreamTurnMeta&,
    turn:      StreamTurnState&,
) -> bool {
    var rem = stream_in;
    for _ in stream_in.len {
        guard rem.len > 0 else { break; }
        var crlf_skip: i64 = 0;
        rem = strip_pipelined_crlf(rem, crlf_skip);
        turn.total_consumed += crlf_skip;
        guard rem.len > 0 && wire_buf_pipeline_can_continue(wire_out, turn.total_handled) &&
            wire_buf_avail(wire_out) >= 256 else {
            break;
        }
        server::reset_server_request_fast(req);
        req.is_https = meta.transport == H1TransportSecurity.Tls;
        let parse_st, consumed = server::parse_http1_wire_request_with_limits(
            rem, req, server.max_header_bytes, server.max_body_bytes,
        );
        if parse_st != server::H1WireParseStatus.Ok || consumed <= 0 {
            let f_res = classify_h1_stream_parse_failure(server, parse_st, rem, wire_out);
            if f_res == StreamTurnResult.ParseFail { turn.conn_wants_close = true; return false; }
            turn.conn_wants_close = false;
            return true;
        }
        let step_meta = StreamTurnMeta {
            client_ip:        meta.client_ip,
            wire_in_len:      meta.wire_in_len,
            saved_consumed:   meta.saved_consumed,
            now_ns:           meta.now_ns,
            tls_sni:          meta.tls_sni,
            already_sent_100: meta.already_sent_100 && turn.total_handled == 0,
            transport:        meta.transport,
        };
        let turn_res, step_consumed, ws_h = dispatch_parsed_stream_turn(
            server, consumed, req, res, wire_out, stage, step_meta, turn,
        );
        if ws_h.upgraded { turn.ws_handoff = ws_h; }
        if turn_res == StreamTurnResult.ParseFail { turn.conn_wants_close = true; return false; }
        if turn_res != StreamTurnResult.Continue || step_consumed <= 0 || step_consumed > rem.len { break; }
        rem = rem[step_consumed..];
    }
    return true;
}

fn try_prepare_single_pipeline_turn<B>(
    server:         const server::HttpServer&,
    stream_in:      const u8[:],
    req:            http::Request&,
    wire_out:       const B&,
    total_consumed: i64&,
    out_has_req:    bool&,
) -> bool {
    guard wire_buf_avail(wire_out) >= 256 else {
        return false;
    }

    var probe_consumed = total_consumed;
    let stream = strip_pipelined_crlf(stream_in, probe_consumed);
    if stream.len == 0 {
        total_consumed = probe_consumed;
        out_has_req = false;
        return true;
    }

    guard try_prepare_fixed_turn_req(server, stream, req, true) else { return false; }
    total_consumed = goose_core::add_sat_i64(probe_consumed, stream.len);
    out_has_req = true;
    return true;
}

inline fn abort_single_turn_overflow<B>(
    server:           const server::HttpServer&,
    wire_out:         B&,
    total_handled:    i64,
    conn_wants_close: bool&,
) -> bool {
    conn_wants_close = true;
    if total_handled == 0 {
        serialize_overflow_error_if_empty(server, wire_out);
    }
    return false;
}

fn finish_single_pipeline_turn<Stage, B>(
    server:   server::HttpServer&,
    req:      http::Request&,
    res:      http::Response&,
    wire_out: B&,
    stage:    Stage&,
    meta:     const StreamTurnMeta&,
    turn:     StreamTurnState&,
) -> bool {
    reset_server_response_fast(res);
    let sni_mismatch, sni_ok = try_reject_sni_host_mismatch(
        server, meta.tls_sni, req, wire_out, meta.transport,
    );
    if sni_mismatch {
        guard sni_ok else {
            return abort_single_turn_overflow(server, wire_out, turn.total_handled, turn.conn_wants_close);
        }
        turn.conn_wants_close = true;
        turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
        return true;
    }
    let is_tr, ok_tr = try_reject_disallowed_trace(server, req.method[..], wire_out);
    if is_tr {
        guard ok_tr else {
            return abort_single_turn_overflow(server, wire_out, turn.total_handled, turn.conn_wants_close);
        }
        turn.conn_wants_close = true;
        turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
        return true;
    }
    let ws_att, ws_h = try_handle_pipelined_websocket_with_stage(
        server, req, meta.now_ns, res, wire_out, stage,
    );
    if ws_att != WsUpgradeAttempt.None {
        if ws_att == WsUpgradeAttempt.Overflow {
            return abort_single_turn_overflow(server, wire_out, turn.total_handled, turn.conn_wants_close);
        }
        if ws_att == WsUpgradeAttempt.Upgraded {
            turn.ws_handoff = ws_h;
        }
        turn.conn_wants_close = true;
        turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
        return true;
    }

    var future = server_internal::new_inline_handler_future(0);
    var sctx = server::ServerStageCtx { now_ns: meta.now_ns, .. };
    let _ = server::execute_server_pipeline_async(
        server.pipeline, server.timer, meta.client_ip, req, meta.now_ns, res, future, sctx, stage,
    );
    if server.allow_shutdown_route && req.url[..] == "/shutdown" && res.status_code == rfc::STATUS_OK {
        server.is_running = false;
    }

    let wants_close = check_and_apply_connection_close(req, res);
    apply_shutdown_connection_close(server, res);
    guard try_emit_100_continue_prefix(sctx, res, false, wire_out) else {
        turn.total_consumed = meta.saved_consumed;
        turn.conn_wants_close = true;
        return turn.total_handled > 0;
    }
    let ok_ser = try_serialize_http1_response_with_date(
        res,
        server.server_name[..],
        server.cached_date,
        wire_out,
        nanos_to_http_date_sec(meta.now_ns),
        resolve_server_header_policy(server),
    );
    guard ok_ser else {
        return abort_single_turn_overflow(server, wire_out, turn.total_handled, turn.conn_wants_close);
    }
    turn.total_handled = goose_core::add_sat_i64(turn.total_handled, 1);
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);

    if wants_close || !server.is_running || req.method[..] == "CONNECT" {
        turn.conn_wants_close = true;
        if req.method[..] == "CONNECT" { turn.total_consumed = meta.wire_in_len; }
    }
    return true;
}
