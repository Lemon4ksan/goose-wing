// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// High-level ergonomic gRPC client abstractions for Unary and Streaming RPCs.
// Supports native gRPC over HTTP/2 & HTTP/3 and gRPC-Web (binary and text).
namespace wing_grpc;

import std;
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import http.headers;
import http.request;
import http.response;
import net.pool;
import net.transport;
import http2.framing;
import http2.hpack;
import wire.types;
import wire.h2;
import wire.hpack;
import wire.h1_exchange;
import client.client;
import client.session.h1_h2_internal;
import client.session.response_stream_internal;
import .constants;
import .framing;
import .status;
import .server;
import .internal;

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// ---- gRPC Request & Response Models -------------------------------------

struct CallConfig {
    service:              u8[..128]      = [],
    method:               u8[..128]      = [],
    timeout_ms:           u64            = 0,
    is_web:               bool           = false,
    is_web_text:          bool           = false,
    use_compression:      bool           = false,
    compression_encoding: u8[..16]       = [],
    metadata:             Metadata[..16] = [],
}

fn new_call_config(service: const u8[:], method: const u8[:]) -> CallConfig {
    var cfg = CallConfig { .. };
    let _ = cfg.service.try_set(service);
    let _ = cfg.method.try_set(method);
    return cfg;
}

struct Response {
    status:           StatusCode       = StatusCode.Ok,
    message:          u8[..256]        = [],
    details:          ErrorDetail[..4] = [],
    is_compressed:    bool             = false,
    is_trailers_only: bool             = false,
    trailers:         http::HeaderMap  = http::HeaderMap { .. },
    payload:          u8[>..]          = [],
}

fn is_success(res: const Response&) -> bool {
    return res.status == StatusCode.Ok;
}

// ---- Header and Request Builders ----------------------------------------

inline fn resolve_client_compression(use_comp: bool, comp_enc: const u8[:]) -> const u8[:], bool {
    let trimmed = comp_enc.trim_lws();
    if trimmed.len > 0 && !trimmed.eq_ascii_fold("identity") {
        return trimmed, true;
    }
    if use_comp {
        return "gzip", true;
    }
    return "identity", false;
}

// Builds a low-level HeaderMap for native HTTP/2 or HTTP/3 framing.
fn build_request_headers(
    cfg:         const CallConfig&,
    host:        const u8[:],
    scheme:      const u8[:],
    out_headers: http::HeaderMap&,
) {
    out_headers.reset_for_keep_alive();

    out_headers.append_header(":method", "POST");
    out_headers.append_header(":scheme", scheme);

    var path_buf: u8[..288] = [];
    path_buf.push('/');
    path_buf.append(cfg.service[..]);
    path_buf.push('/');
    path_buf.append(cfg.method[..]);
    out_headers.append_header(":path", path_buf[..]);

    out_headers.append_header(":authority", host);

    if cfg.is_web_text {
        out_headers.append_header("content-type", rfc::GRPC_WEB_TEXT_PROTO);
        out_headers.append_header("accept", rfc::GRPC_WEB_TEXT_PROTO);
    } else if cfg.is_web {
        out_headers.append_header("content-type", rfc::GRPC_WEB_CONTENT_TYPE_PROTO);
    } else {
        out_headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    }

    out_headers.append_header("te", "trailers");

    if cfg.timeout_ms > 0 {
        var timeout_buf: u8[..32] = [];
        encode_timeout(cfg.timeout_ms, timeout_buf);
        out_headers.append_header(rfc::HEADER_GRPC_TIMEOUT, timeout_buf[..]);
    }

    let comp_enc, is_comp = resolve_client_compression(cfg.use_compression, cfg.compression_encoding[..]);
    if is_comp {
        out_headers.append_header(rfc::HEADER_GRPC_ENCODING, comp_enc);
    }
    out_headers.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, "identity,gzip,deflate,zstd");

    for &m in cfg.metadata {
        if grpc_internal::is_valid_custom_metadata(m.key[..], m.value[..]) {
            out_headers.append_header(m.key[..], m.value[..]);
        }
    }
}

// Builds a high-level Client Request object for dispatch through Session / Client.
fn build_http_request(
    cfg:            const CallConfig&,
    base_url:       const u8[:],
    serialized_msg: const u8[:],
    out_req:        http::Request&,
) {
    let _ = out_req.method.try_set("POST");
    out_req.timeout = cfg.timeout_ms as! i64;

    let _ = out_req.url.try_set(base_url);
    let need_slash = block {
        let u = out_req.url[..];
        guard u.len > 0 else { break true; }
        let last_idx = u.len - 1;
        guard last_idx >= 0 && last_idx < u.len else { break true; }
        break u[last_idx] != '/';
    };
    if need_slash {
        let _ = out_req.url.try_push('/');
    }
    let _ = out_req.url.try_append(cfg.service[..]);
    let _ = out_req.url.try_push('/');
    let _ = out_req.url.try_append(cfg.method[..]);

    out_req.headers.clear();
    out_req.presence_mask = 0;

    if cfg.is_web_text {
        out_req.set_header("content-type", rfc::GRPC_WEB_TEXT_PROTO);
        out_req.set_header("accept", rfc::GRPC_WEB_TEXT_PROTO);
    } else if cfg.is_web {
        out_req.set_header("content-type", rfc::GRPC_WEB_CONTENT_TYPE_PROTO);
    } else {
        out_req.set_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    }

    out_req.set_header("te", "trailers");

    if cfg.timeout_ms > 0 {
        var timeout_buf: u8[..32] = [];
        encode_timeout(cfg.timeout_ms, timeout_buf);
        out_req.set_header(rfc::HEADER_GRPC_TIMEOUT, timeout_buf[..]);
    }

    let comp_enc, is_comp = resolve_client_compression(cfg.use_compression, cfg.compression_encoding[..]);
    if is_comp {
        out_req.set_header(rfc::HEADER_GRPC_ENCODING, comp_enc);
    }
    out_req.set_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, "identity,gzip,deflate,zstd");
    grpc_internal::append_custom_metadata_to_request(out_req, cfg.metadata[..]);

    out_req.body.clear();
    if cfg.is_web_text {
        var raw_lpm: u8[>..] = [];
        let _ = try_encode_lpm(serialized_msg, raw_lpm, is_comp, comp_enc);
        encode_web_text(raw_lpm[..], out_req.body);
    } else {
        let _ = try_encode_lpm(serialized_msg, out_req.body, is_comp, comp_enc);
    }
}

// ---- Unary Response Parser ----------------------------------------------

// Parses a unary gRPC or gRPC-Web response from headers, trailers, and body bytes.
//
// Example:
//   body = "\x00\x00\x00\x00\x05hello", is_web = false
//   returns: ok = true, out_resp.payload = "hello", out_resp.status = Ok
fn parse_unary_response(
    res_headers:  const http::HeaderMap&,
    res_trailers: const http::HeaderMap&,
    body:         const u8[:],
    is_web:       bool,
    out_resp:     Response&,
) -> bool {
    out_resp.payload.clear();
    out_resp.message.clear();
    out_resp.details.clear();
    out_resp.trailers.clear();
    out_resp.is_compressed = false;
    out_resp.is_trailers_only = false;

    if is_web {
        return grpc_internal::parse_web_unary_body(res_headers, res_trailers, body, out_resp);
    }

    let ct = res_headers.get_header("content-type");
    if ct.len > 0 && !grpc_internal::matches_media_type(ct.trim_lws(), rfc::GRPC_CONTENT_TYPE) {
        out_resp.status = status_from_http(grpc_internal::resolve_effective_http_status(res_headers));
        return false;
    }

    http::copy_headers(res_trailers, out_resp.trailers);
    let has_wire_status = extract_status(res_headers, res_trailers, out_resp.status, out_resp.message);
    var details_b64 = res_trailers.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    if details_b64.len == 0 {
        details_b64 = res_headers.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    }
    if details_b64.len > 0 {
        let _ = decode_status_details(
            details_b64, out_resp.status, out_resp.status, out_resp.message, out_resp.details,
        );
    }
    let enc_hdr = res_headers.get_header(rfc::HEADER_GRPC_ENCODING);
    return grpc_internal::decode_native_unary_body(body, enc_hdr, has_wire_status, out_resp);
}

// ---- High-Level RPC Invocation via Client -------------------------------

// Parses a numeric gRPC status code from string.
//
// Example:
//   status_val = "0"
//   returns: 0
fn parse_status_code(status_val: const u8[:]) -> u32 {
    let trimmed = status_val.trim_lws();
    guard trimmed.len > 0 else { return 2; }
    let status_int, ok_code = trimmed.parse_u32_dec();
    if ok_code {
        return status_int;
    }
    return 2;
}

// Processes incoming gRPC-Web response body and trailers.
fn process_web_response(
    body:     const u8[:],
    ct:       const u8[:],
    out_resp: Response&,
    enc_hdr:  const u8[:] = "",
) -> bool {
    guard grpc_internal::is_web(ct) else {
        out_resp.status = StatusCode.Unknown;
        return false;
    }
    var wire_bytes: u8[>..] = [];
    if grpc_internal::is_web_text(ct) {
        guard decode_web_text(body, wire_bytes) else {
            return grpc_internal::fail_web_decode(out_resp);
        }
    } else {
        wire_bytes.append(body);
    }

    var found_trailer = false;
    var found_data = false;
    guard grpc_internal::scan_web_unary_frames(wire_bytes[..], out_resp, found_data, found_trailer, enc_hdr) else {
        return grpc_internal::fail_web_decode(out_resp);
    }
    guard found_trailer else {
        out_resp.payload.clear();
        out_resp.status = StatusCode.Internal;
        return false;
    }
    if !found_data {
        out_resp.is_trailers_only = true;
        if out_resp.status == StatusCode.Ok {
            out_resp.status = StatusCode.Internal;
            return false;
        }
    }
    return true;
}

// Dispatches a Unary RPC through a client session, handling URL construction,
// LPM serialization, and response parsing.
fn unary_call(
    session:     client::Session&,
    base_url:    const u8[:],
    cfg:         const CallConfig&,
    request_msg: const u8[:],
    out_resp:    Response&,
) -> bool {
    out_resp.payload.clear();
    out_resp.message.clear();
    out_resp.details.clear();
    out_resp.trailers.clear();
    out_resp.is_compressed = false;
    out_resp.is_trailers_only = false;

    var req = http::new_request("POST", "");
    cfg.build_http_request(base_url, request_msg, req);

    let res, err = client::do(session, req);
    guard http::ok(err) else {
        let rst_hdr = res.trailer("x-wing-h2-rst-code");
        if rst_hdr.len > 0 {
            let rst_code, ok_rst = rst_hdr.parse_u32_dec();
            out_resp.status = if ok_rst { h2_error_to_status(rst_code) } else { StatusCode.Unavailable };
        } else if err.kind == http::ErrorKind.Timeout {
            out_resp.status = StatusCode.DeadlineExceeded;
        } else {
            out_resp.status = StatusCode.Unavailable;
        }
        let err_msg = err.message[..];
        let take_err = min(err_msg.len, out_resp.message.cap);
        guard take_err >= 0 && take_err <= err_msg.len else { return false; }
        let _ = out_resp.message.try_set(err_msg[..take_err]);
        return false;
    }

    let rst_after = res.trailer("x-wing-h2-rst-code");
    if rst_after.len > 0 {
        let rst_code, ok_rst = rst_after.parse_u32_dec();
        out_resp.status = if ok_rst { h2_error_to_status(rst_code) } else { StatusCode.Internal };
        return false;
    }

    let has_wire_status = grpc_internal::extract_client_response_status(res, out_resp);
    let ct = res.header("content-type");
    if cfg.is_web || cfg.is_web_text {
        guard grpc_internal::is_web(ct) else {
            out_resp.status = status_from_http(res.status_code);
            return false;
        }
        if res.body.len == 0 && has_wire_status {
            out_resp.is_trailers_only = true;
            if out_resp.status == StatusCode.Ok {
                out_resp.status = StatusCode.Internal;
                return false;
            }
            return true;
        }
        let ok_web = process_web_response(res.body[..], ct, out_resp, res.header(rfc::HEADER_GRPC_ENCODING));
        if res.status_code != 200 && out_resp.status == StatusCode.Ok {
            out_resp.status = status_from_http(res.status_code);
        }
        return ok_web;
    }

    guard grpc_internal::matches_media_type(ct.trim_lws(), rfc::GRPC_CONTENT_TYPE) else {
        out_resp.status = status_from_http(res.status_code);
        return false;
    }
    let enc_hdr = res.header(rfc::HEADER_GRPC_ENCODING);
    return grpc_internal::decode_native_unary_body(res.body[..], enc_hdr, has_wire_status, out_resp);
}

// ---- Streaming RPC Client Session (Bidi & Server Streaming) --------------

struct ClientStreamOptions {
    is_web:               bool     = false,
    use_compression:      bool     = false,
    compression_encoding: u8[..16] = [],
    recv_encoding:        u8[..32] = [],
    max_message_size:     u32      = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE,
    timeout_ms:           u64      = 0,
}

struct ClientStream {
    stream_id:            u32                = 0,
    is_active:            bool               = true,
    is_web:               bool               = false,
    use_compression:      bool               = false,
    compression_encoding: u8[..16]           = [],
    recv_encoding:        u8[..32]           = [],
    conn_id:              i32                = -1,
    hpack_idx:            i32                = -1,
    deadline_mono_ns:     u64                = 0,
    timeout_ms:           u64                = 0,
    max_frame_size:       u32                = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    stream_send_window:   i64                = rfc::H2_DEFAULT_WINDOW_SIZE,
    pending_conn_wu:      u32                = 0,
    pending_stream_wu:    u32                = 0,
    send_closed:          bool               = false,
    recv_closed:          bool               = false,
    got_headers:          bool               = false,
    cancelled:            bool               = false,
    retire_conn:          bool               = false,
    await_cont:           bool               = false,
    cont_hdr:             http2::FrameHeader = http2::FrameHeader { .. },
    cont_buf:             u8[..65536]        = [],
    rx_buf:               u8[..65536]        = [],
    response_headers:     http::HeaderMap    = http::HeaderMap { .. },
    trailers:             http::HeaderMap    = http::HeaderMap { .. },
    status:               StatusCode         = StatusCode.Ok,
    status_message:       u8[..256]          = [],
    details:              ErrorDetail[..4]   = [],
    parser:               StreamParser       = StreamParser { .. },
}

fn new_client_stream(
    stream_id: u32,
    opts:      ClientStreamOptions = ClientStreamOptions { .. },
) -> ClientStream {
    var stream = ClientStream {
        stream_id:            stream_id,
        is_active:            true,
        is_web:               opts.is_web,
        use_compression:      opts.use_compression,
        compression_encoding: opts.compression_encoding,
        recv_encoding:        opts.recv_encoding,
        parser:               new_stream_parser(opts.max_message_size),
        timeout_ms:           opts.timeout_ms,
        ..
    };
    let enc, is_comp = resolve_client_compression(opts.use_compression, opts.compression_encoding[..]);
    stream.use_compression = is_comp;
    if is_comp {
        let _ = stream.compression_encoding.try_set(enc);
    }
    return stream;
}

// Serializes an outbound message into wire LPM format for streaming send.
fn write_stream_message<B>(stream: ClientStream&, payload: const u8[:], out: B&) {
    let enc, is_comp = resolve_client_compression(stream.use_compression, stream.compression_encoding[..]);
    let _ = try_encode_lpm(payload, out, is_comp, enc);
}

// Feeds an inbound raw network or HTTP/2 DATA frame chunk into the stream parser.
fn feed_stream_chunk(stream: ClientStream&, chunk: const u8[:]) -> bool {
    return stream.parser.feed(chunk);
}

// Reads the next completed inbound message from the stream.
fn read_stream_message<B>(stream: ClientStream&, out: B&, out_compressed: bool&) -> bool {
    guard stream.parser.next_message(out, out_compressed) else { return false; }
    guard validate_recv_compression(out_compressed, stream.recv_encoding[..], false) == StatusCode.Ok else {
        out.clear();
        return false;
    }
    if out_compressed {
        let max_sz = if stream.parser.max_size > 0 {
            stream.parser.max_size
        } else {
            rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE
        };
        var decomp_buf: u8[>..] = [];
        let ok_dec, _ = grpc_internal::decompress_grpc_payload(
            out[..], stream.recv_encoding[..], max_sz, decomp_buf,
        );
        out.clear();
        guard ok_dec && out.try_append(decomp_buf[..]) else {
            out.clear();
            return false;
        }
    }
    return true;
}

// ---- Live HTTP/2 Streaming Session Helpers -------------------------------

inline fn is_client_stream_deadline_exceeded(stream: const ClientStream&) -> bool {
    guard stream.deadline_mono_ns > 0 else { return false; }
    let now_ns = core::as_nanos(core::monotonic_now());
    return now_ns > stream.deadline_mono_ns;
}

inline fn calc_stream_step_timeout_ms(stream: const ClientStream&, fallback_ms: u32 = 5000) -> u32, bool {
    guard stream.deadline_mono_ns > 0 else { return fallback_ms, true; }
    let now_ns = core::as_nanos(core::monotonic_now());
    guard now_ns <= stream.deadline_mono_ns else { return 0, false; }
    let rem_ns = stream.deadline_mono_ns - now_ns;
    let rem_ms = max(1, (rem_ns + 999999) / 1000000);
    return min(rem_ms, fallback_ms) as u32, true;
}

inline fn encode_client_stream_headers<B>(
    cfg:          const CallConfig&,
    url_val:      const core::Url&,
    is_https:     bool,
    enc_dt:       http2::DynamicTable&,
    stream_id:    u32,
    send_preface: bool,
    out:          B&,
) -> bool {
    var hdrs = http::HeaderMap { .. };
    var host_buf: u8[..300] = [];
    core::format_outgoing_host(url_val, host_buf);
    let scheme_str: const u8[:] = if is_https { "https" } else { "http" };
    var pseudo = http2::PseudoHeaders {
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        ..
    };
    var path_buf: u8[..288] = [];
    guard path_buf.try_push('/') &&
        path_buf.try_append(cfg.service[..]) &&
        path_buf.try_push('/') &&
        path_buf.try_append(cfg.method[..]) else { return false; }
    guard pseudo.method.try_set("POST") &&
        pseudo.scheme.try_set(scheme_str) &&
        pseudo.authority.try_set(host_buf[..]) &&
        pseudo.path.try_set(path_buf[..]) else { return false; }

    let ct: const u8[:] = if cfg.is_web_text {
        rfc::GRPC_WEB_TEXT_PROTO
    } else if cfg.is_web {
        rfc::GRPC_WEB_CONTENT_TYPE_PROTO
    } else {
        rfc::GRPC_CONTENT_TYPE_PROTO
    };
    guard hdrs.append_header("content-type", ct)
        && hdrs.append_header("te", "trailers")
        && hdrs.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, "identity,gzip,deflate,zstd") else {
        return false;
    }
    if cfg.timeout_ms > 0 {
        var t_buf: u8[..32] = [];
        encode_timeout(cfg.timeout_ms, t_buf);
        guard hdrs.append_header(rfc::HEADER_GRPC_TIMEOUT, t_buf[..]) else { return false; }
    }
    let comp_enc, is_comp = resolve_client_compression(cfg.use_compression, cfg.compression_encoding[..]);
    if is_comp {
        guard hdrs.append_header(rfc::HEADER_GRPC_ENCODING, comp_enc) else { return false; }
    }
    for &m in cfg.metadata {
        if grpc_internal::is_valid_custom_metadata(m.key[..], m.value[..]) {
            guard hdrs.append_header(m.key[..], m.value[..]) else { return false; }
        }
    }
    if send_preface {
        guard out.try_append(rfc::H2_CLIENT_PREFACE) else { return false; }
        let cli_settings: wire::WireSetting[1] = [
            wire::WireSetting { id: rfc::H2_SETTING_ENABLE_PUSH, val: 0 },
        ];
        guard wire::encode_settings_frame(cli_settings[..], out) else { return false; }
    }
    return wire::encode_h2_headers_frame_from_map(enc_dt, stream_id, pseudo, hdrs, false, out, 16384);
}

inline fn flush_client_h2_window_updates(conn: net::PooledConnection&, stream: ClientStream&) -> bool {
    var ctrl: u8[..64] = [];
    if stream.pending_conn_wu > 0 {
        guard wire::encode_window_update_frame(0, stream.pending_conn_wu, ctrl) else { return false; }
        stream.pending_conn_wu = 0;
    }
    if stream.pending_stream_wu > 0 && !stream.recv_closed {
        guard wire::encode_window_update_frame(stream.stream_id, stream.pending_stream_wu, ctrl) else {
            return false;
        }
        stream.pending_stream_wu = 0;
    } else {
        stream.pending_stream_wu = 0;
    }
    guard ctrl.len > 0 else { return true; }
    return grpc_internal::send_transport_all(conn.transport, ctrl[..]);
}

inline fn apply_client_stream_server_settings(
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    stream:  ClientStream&,
    ctrl:    u8[..128]&,
) -> bool {
    guard (payload.len % 6) == 0 else { return false; }
    var off: i64 = 0;
    loop {
        guard off >= 0 && off + 6 <= payload.len else { break; }
        let sid = core::read_be_u16(payload, off);
        let sval = core::read_be_u32(payload, off + 2);
        if sid == rfc::H2_SETTING_HEADER_TABLE_SIZE {
            let cap = min(sval as u64, http2::HPACK_MAX_ARENA_BYTES);
            enc_dt.max_allowed_size = cap;
            enc_dt.current_max_size = cap;
            http2::evict_until(enc_dt, cap);
        } else if sid == rfc::H2_SETTING_MAX_FRAME_SIZE {
            guard sval >= rfc::H2_DEFAULT_MAX_FRAME_SIZE && sval <= rfc::H2_MAX_FRAME_SIZE_LIMIT else {
                return false;
            }
            stream.max_frame_size = sval;
        } else if sid == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            guard sval <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            let delta = (sval as i64) - conn.h2_peer_initial_window_size;
            let next_sw = core::add_sat_i64(stream.stream_send_window, delta);
            guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            stream.stream_send_window = next_sw;
            conn.h2_peer_initial_window_size = sval;
        }
        off += 6;
    }
    let ack = wire::WireFrameHeader {
        length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
    };
    return wire::encode_frame_header(ack, ctrl);
}

inline fn handle_client_h2_ctrl_frame(
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    stream:  ClientStream&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
            return hdr.length == 0;
        }
        var ctrl: u8[..128] = [];
        guard apply_client_stream_server_settings(payload, conn, enc_dt, stream, ctrl) else { return false; }
        return grpc_internal::send_transport_all(conn.transport, ctrl[..]);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        guard payload.len == 8 else { return false; }
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ping_data: u8[8] = [0; 8];
            for i in 8 { ping_data[i] = payload[i]; }
            var ctrl: u8[..32] = [];
            guard wire::encode_ping_frame(ping_data, true, ctrl) else { return false; }
            return grpc_internal::send_transport_all(conn.transport, ctrl[..]);
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = (core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return false; }
        if hdr.stream_id == 0 {
            let next_cw = core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_cw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            conn.h2_peer_conn_send_window = next_cw;
        } else if hdr.stream_id == stream.stream_id {
            let next_sw = core::add_sat_i64(stream.stream_send_window, inc);
            guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            stream.stream_send_window = next_sw;
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        conn.no_new_exchanges = true;
        stream.retire_conn = true;
        guard payload.len >= 8 else { return false; }
        let last_sid = core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        let err_code = core::read_be_u32(payload, 4);
        if last_sid < stream.stream_id {
            stream.status = h2_error_to_status(err_code);
            stream.recv_closed = true;
            stream.is_active = false;
            return false;
        }
        return true;
    }
    return true;
}

inline fn apply_client_stream_initial_headers(
    hdr_flags: u8,
    pseudo:    const http2::PseudoHeaders&,
    hdrs:      const http::HeaderMap&,
    stream:    ClientStream&,
) -> bool {
    let is_end = (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard pseudo.has_status else { return false; }
    if pseudo.status >= 100 && pseudo.status < 200 {
        return !is_end;
    }
    stream.got_headers = true;
    http::copy_headers(hdrs, stream.response_headers);
    let enc_hdr = hdrs.get_header(rfc::HEADER_GRPC_ENCODING).trim_lws();
    if enc_hdr.len > 0 {
        let _ = stream.recv_encoding.try_set(enc_hdr);
    }
    guard is_end else { return true; }
    http::copy_headers(hdrs, stream.trailers);
    let _ = extract_status(hdrs, hdrs, stream.status, stream.status_message);
    let det_b64 = hdrs.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    if det_b64.len > 0 {
        let _ = decode_status_details(
            det_b64, stream.status, stream.status, stream.status_message, stream.details,
        );
    }
    if pseudo.status != 200 && stream.status == StatusCode.Ok {
        stream.status = status_from_http(pseudo.status);
    }
    stream.recv_closed = true;
    stream.is_active = false;
    return true;
}

inline fn apply_client_stream_headers_block(
    hdr_flags: u8,
    frag:      const u8[:],
    dec_dt:    http2::DynamicTable&,
    stream:    ClientStream&,
) -> bool {
    var pseudo = http2::PseudoHeaders { .. };
    var hdrs = http::HeaderMap { .. };
    let derr = wire::decode_hpack_to_map(dec_dt, frag, pseudo, hdrs, 65535, true);
    guard derr == rfc::H2_ERR_NO_ERROR else { return false; }
    if !stream.got_headers {
        return apply_client_stream_initial_headers(hdr_flags, pseudo, hdrs, stream);
    }

    let is_end = (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard is_end else { return false; }
    http::copy_headers(hdrs, stream.trailers);
    let _ = extract_status(stream.response_headers, hdrs, stream.status, stream.status_message);
    let tr_det_b64 = hdrs.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    if tr_det_b64.len > 0 {
        let _ = decode_status_details(
            tr_det_b64, stream.status, stream.status, stream.status_message, stream.details,
        );
    } else {
        let hdr_det_b64 = stream.response_headers.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
        if hdr_det_b64.len > 0 {
            let _ = decode_status_details(
                hdr_det_b64, stream.status, stream.status, stream.status_message, stream.details,
            );
        }
    }
    stream.recv_closed = true;
    stream.is_active = false;
    return true;
}

inline fn process_client_h2_stream_frame(
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    dec_dt:  http2::DynamicTable&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    stream:  ClientStream&,
) -> bool {
    if stream.await_cont {
        guard hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == stream.stream_id else {
            return false;
        }
        guard stream.cont_buf.try_append(payload) else { return false; }
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
            return true;
        }
        stream.await_cont = false;
        return apply_client_stream_headers_block(stream.cont_hdr.flags, stream.cont_buf[..], dec_dt, stream);
    }
    guard hdr.frame_type != rfc::H2_FRAME_CONTINUATION else { return false; }
    if hdr.stream_id == 0 ||
        (hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == stream.stream_id) {
        return handle_client_h2_ctrl_frame(hdr, payload, conn, enc_dt, stream);
    }
    if hdr.stream_id != stream.stream_id {
        return client_internal::mux_queue_other_stream_frame(stream.hpack_idx, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        guard payload.len >= 4 else { return false; }
        let rst_code = core::read_be_u32(payload, 0);
        stream.status = h2_error_to_status(rst_code);
        stream.recv_closed = true;
        stream.is_active = false;
        return false;
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        let frag, ferr = http2::extract_headers_frame_payload(hdr, payload);
        guard ferr == rfc::H2_ERR_NO_ERROR else { return false; }
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
            stream.cont_buf.clear();
            guard stream.cont_buf.try_append(frag) else { return false; }
            stream.cont_hdr = hdr;
            stream.await_cont = true;
            return true;
        }
        return apply_client_stream_headers_block(hdr.flags, frag, dec_dt, stream);
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        guard stream.got_headers else { return false; }
        let d_slice, derr = http2::extract_padded_frame_payload(hdr, payload);
        guard derr == rfc::H2_ERR_NO_ERROR else { return false; }
        if d_slice.len > 0 {
            guard stream.parser.feed(d_slice) else { return false; }
        }
        if hdr.length > 0 {
            stream.pending_conn_wu = core::add_sat_u32(stream.pending_conn_wu, hdr.length);
            stream.pending_stream_wu = core::add_sat_u32(stream.pending_stream_wu, hdr.length);
        }
        if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
            stream.recv_closed = true;
            stream.is_active = false;
        }
        return flush_client_h2_window_updates(conn, stream);
    }
    return true;
}

inline fn drain_buffered_client_h2_frames(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool, bool {
    guard client_internal::mux_pop_frames_for_stream(stream.hpack_idx, stream.stream_id, stream.rx_buf) else {
        return false, true;
    }
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..16384] = [];
    for _ in 128 {
        let ready, ok_pop = client_internal::try_pop_buffered_h2_frame(stream.rx_buf, hdr, pay);
        guard ok_pop else { return false, true; }
        if !ready { return true, false; }
        guard process_client_h2_stream_frame(conn, enc_dt, dec_dt, hdr, pay[..], stream) else {
            return false, true;
        }
        if stream.recv_closed {
            return true, true;
        }
    }
    return true, false;
}

inline fn read_client_h2_step(
    conn:        net::PooledConnection&,
    enc_dt:      http2::DynamicTable&,
    dec_dt:      http2::DynamicTable&,
    stream:      ClientStream&,
    fallback_ms: u32 = 5000,
) -> bool {
    let rem_ms, ok_dl = calc_stream_step_timeout_ms(stream, fallback_ms);
    if !ok_dl {
        stream.status = StatusCode.DeadlineExceeded;
        return false;
    }
    var scratch: u8[4096] = [0; 4096];
    let n = conn.transport.recv_slice(scratch[..], rem_ms);
    guard n > 0 && n <= scratch.len && stream.rx_buf.try_append(scratch[..n]) else {
        if is_client_stream_deadline_exceeded(stream) {
            stream.status = StatusCode.DeadlineExceeded;
        } else if stream.status == StatusCode.Ok && !stream.recv_closed {
            stream.status = StatusCode.Unavailable;
        }
        return false;
    }
    let ok_drain, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
    return ok_drain;
}

// Opens a live multiplexed HTTP/2 client stream on `session` for unary, server, client, or bidi RPCs.
fn open_client_stream(
    session:    client::Session&,
    base_url:   const u8[:],
    cfg:        const CallConfig&,
    out_stream: ClientStream&,
) -> bool {
    var tmp_cfg = CallConfig {
        service:              cfg.service,
        method:               cfg.method,
        timeout_ms:           cfg.timeout_ms,
        is_web:               cfg.is_web,
        is_web_text:          cfg.is_web_text,
        use_compression:      cfg.use_compression,
        compression_encoding: cfg.compression_encoding,
        metadata:             cfg.metadata,
    };
    var probe_req = http::new_request("POST", "");
    tmp_cfg.build_http_request(base_url, "", probe_req);

    let now_us = client::effective_clock_us(session);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    let now_ns = (core::as_nanos(core::monotonic_now()) as i64);
    var url_val = core::Url { .. };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let url_err = client_internal::prepare_stream_url_and_proxy(
        session, probe_req, now_sec, url_val, proxy_url, proxy_chain,
    );
    guard http::ok(url_err) else { return false; }

    let signal = client::AbortSignal { .. };
    let conn_id, dial_err = client_internal::acquire_stream_pooled_conn(
        session, probe_req, url_val, proxy_url[..], proxy_chain, now_sec, now_ms, now_ns, signal,
    );
    guard conn_id >= 0 && http::ok(dial_err) else { return false; }

    let c_idx: i64 = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        session.pool.close_pooled_connection(conn_id);
        return false;
    }

    var keep_open = false;
    defer if !keep_open { session.pool.close_pooled_connection(conn_id); };

    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    guard conn.protocol == net::NegotiatedProtocol.Http2 else { return false; }
    let sid = conn.next_h2_stream_id;
    guard sid > 0 && sid <= rfc::H2_MAX_STREAM_ID && (sid & 1) == 1 else {
        conn.no_new_exchanges = true;
        return false;
    }
    let hpack_idx, is_new = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 else { return false; }
    if is_new { http2::reset_hpack_slot(hpack_idx); }
    let enc_dt .= http2::hpack_enc_slot(hpack_idx);

    var wire_out: u8[..16384] = [];
    guard encode_client_stream_headers(
        cfg, url_val, url_val.is_secure_scheme(), enc_dt, sid, !conn.h2_preface_sent, wire_out,
    ) else { return false; }
    guard grpc_internal::send_transport_all(conn.transport, wire_out[..]) else { return false; }

    conn.h2_preface_sent = true;
    let next_sid = core::add_sat_u64(sid, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }

    out_stream = new_client_stream(sid, ClientStreamOptions {
        is_web:               cfg.is_web,
        use_compression:      cfg.use_compression,
        compression_encoding: cfg.compression_encoding,
        timeout_ms:           cfg.timeout_ms,
        ..
    });
    out_stream.conn_id = conn_id;
    out_stream.hpack_idx = hpack_idx;
    out_stream.stream_send_window = conn.h2_peer_initial_window_size;
    if cfg.timeout_ms > 0 {
        let base_ns = core::as_nanos(core::monotonic_now());
        out_stream.deadline_mono_ns = core::add_sat_u64(base_ns, core::mul_sat_u64(cfg.timeout_ms, 1000000));
    }
    if conn.rx_buf.len > 0 {
        guard out_stream.rx_buf.try_append(conn.rx_buf[..]) else { return false; }
        conn.rx_buf.clear();
    }
    keep_open = true;
    return true;
}

// Cancels an active live HTTP/2 stream by sending RST_STREAM (CANCEL by default).
fn cancel_stream(
    session:    client::Session&,
    stream:     ClientStream&,
    error_code: u32 = rfc::H2_ERR_CANCEL,
) -> bool {
    stream.cancelled = true;
    stream.is_active = false;
    if stream.status == StatusCode.Ok {
        stream.status = if error_code == rfc::H2_ERR_CANCEL {
            StatusCode.Cancelled
        } else {
            h2_error_to_status(error_code)
        };
    }
    guard stream.conn_id >= 0 && stream.stream_id > 0 else { return true; }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    var rst_buf: u8[..16] = [];
    guard wire::encode_rst_stream_frame(stream.stream_id, error_code, rst_buf) else { return false; }
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    return grpc_internal::send_transport_all(session.pool.conns[c_idx].transport, rst_buf[..]);
}

inline fn wait_for_client_send_window(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool {
    for _ in 64 {
        let avail = min(stream.stream_send_window, conn.h2_peer_conn_send_window);
        if avail > 0 { return true; }
        guard read_client_h2_step(conn, enc_dt, dec_dt, stream, 5000) else { return false; }
        if stream.recv_closed { return false; }
    }
    return false;
}

// Sends a length-prefixed gRPC message on a live HTTP/2 client stream, respecting flow control and deadlines.
fn send_stream_message(
    session:    client::Session&,
    stream:     ClientStream&,
    payload:    const u8[:],
    end_stream: bool = false,
) -> bool {
    guard stream.is_active && !stream.send_closed && !stream.cancelled && stream.conn_id >= 0 else {
        return false;
    }
    if is_client_stream_deadline_exceeded(stream) {
        let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
        stream.status = StatusCode.DeadlineExceeded;
        return false;
    }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    guard stream.hpack_idx >= 0 else { return false; }
    let conn .= session.pool.conns[c_idx];
    let enc_dt .= http2::hpack_enc_slot(stream.hpack_idx);
    let dec_dt .= http2::hpack_dec_slot(stream.hpack_idx);

    var lpm_buf: u8[>..] = [];
    let comp_enc, is_comp = resolve_client_compression(stream.use_compression, stream.compression_encoding[..]);
    guard try_encode_lpm(payload, lpm_buf, is_comp, comp_enc) else { return false; }

    var off:        i64         = 0;
    var wire_chunk: u8[..16400] = [];
    let max_f = max(1, min(stream.max_frame_size as i64, rfc::H2_DEFAULT_MAX_FRAME_SIZE));
    loop {
        guard off >= 0 && off < lpm_buf.len else { break; }
        guard wait_for_client_send_window(conn, enc_dt, dec_dt, stream) else { return false; }
        let avail = min(stream.stream_send_window, conn.h2_peer_conn_send_window);
        let chunk = min(lpm_buf.len - off, min(max_f, avail));
        guard chunk > 0 && chunk <= lpm_buf.len - off else { return false; }
        let end_off = off + chunk;
        guard end_off >= off && end_off <= lpm_buf.len else { return false; }
        let is_last = end_stream && (end_off >= lpm_buf.len);
        wire_chunk.clear();
        guard wire::encode_data_frame(stream.stream_id, lpm_buf[off..end_off], is_last, wire_chunk) else {
            return false;
        }
        guard grpc_internal::send_transport_all(conn.transport, wire_chunk[..]) else { return false; }
        stream.stream_send_window = core::sub_sat_i64(stream.stream_send_window, chunk);
        conn.h2_peer_conn_send_window = core::sub_sat_i64(conn.h2_peer_conn_send_window, chunk);
        off += chunk;
    }
    if end_stream {
        stream.send_closed = true;
    }
    return true;
}

// Closes the local send side (half-close) of a live HTTP/2 client stream.
fn close_send_stream(session: client::Session&, stream: ClientStream&) -> bool {
    guard !stream.send_closed else { return true; }
    guard stream.conn_id >= 0 && stream.stream_id > 0 && !stream.cancelled else { return false; }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    var end_buf: u8[..16] = [];
    guard wire::encode_data_frame(stream.stream_id, "", true, end_buf) else { return false; }
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    guard grpc_internal::send_transport_all(session.pool.conns[c_idx].transport, end_buf[..]) else { return false; }
    stream.send_closed = true;
    return true;
}

// Receives the next decoded inbound message from a live HTTP/2 client stream.
fn recv_stream_message<B>(
    session:        client::Session&,
    stream:         ClientStream&,
    out:            B&,
    out_compressed: bool&,
) -> bool {
    if read_stream_message(stream, out, out_compressed) {
        return true;
    }
    guard !stream.recv_closed && !stream.cancelled && stream.conn_id >= 0 && stream.hpack_idx >= 0 else {
        return false;
    }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    let enc_dt .= http2::hpack_enc_slot(stream.hpack_idx);
    let dec_dt .= http2::hpack_dec_slot(stream.hpack_idx);

    let ok_buf, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
    if !ok_buf { return false; }
    if read_stream_message(stream, out, out_compressed) { return true; }
    guard !stream.recv_closed else { return false; }

    for _ in 2048 {
        if is_client_stream_deadline_exceeded(stream) {
            let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
            stream.status = StatusCode.DeadlineExceeded;
            return false;
        }
        guard read_client_h2_step(conn, enc_dt, dec_dt, stream, 5000) else {
            if is_client_stream_deadline_exceeded(stream) {
                let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
                stream.status = StatusCode.DeadlineExceeded;
            }
            return read_stream_message(stream, out, out_compressed);
        }
        if read_stream_message(stream, out, out_compressed) { return true; }
        if stream.recv_closed { return false; }
    }
    return false;
}

// Idempotently closes a live HTTP/2 client stream and returns or closes its pooled connection.
fn close_client_stream(session: client::Session&, stream: ClientStream&) {
    guard stream.conn_id >= 0 else {
        stream.is_active = false;
        return;
    }
    let cid = stream.conn_id;
    let c_idx: i64 = session.pool.find_connection_index(cid);
    if c_idx >= 0 && c_idx < session.pool.conns.len {
        let conn .= session.pool.conns[c_idx];
        if (!stream.recv_closed || !stream.send_closed) && !stream.cancelled && stream.stream_id > 0 {
            var rst_buf: u8[..16] = [];
            if wire::encode_rst_stream_frame(stream.stream_id, rfc::H2_ERR_CANCEL, rst_buf) {
                let _ = grpc_internal::send_transport_all(conn.transport, rst_buf[..]);
            }
            stream.retire_conn = true;
        }
        if !stream.retire_conn && !conn.no_new_exchanges && stream.rx_buf.len == 0 {
            let now_ns = core::as_nanos(core::monotonic_now()) as i64;
            session.pool.release_connection(cid, now_ns);
        } else {
            session.pool.close_pooled_connection(cid);
        }
    } else {
        session.pool.close_pooled_connection(cid);
    }
    stream.conn_id = -1;
    stream.is_active = false;
}
