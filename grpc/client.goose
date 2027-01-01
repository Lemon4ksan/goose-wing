// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC & gRPC-Web Client (Unary and Streaming RPCs) ===
//
// Module map:
//   config/req -> new_call_config / build_request_headers / build_http_request
//   unary RPC  -> parse_unary_response / process_web_response / unary_call
//   streaming  -> {open,close}_client_stream / {send,recv}_stream_message / cancel_stream
//
// Usage:
//   let cfg = grpc::new_call_config("helloworld.Greeter", "SayHello");
//   grpc::build_http_request(cfg, "https://api.example.com", payload, req);

// High-level ergonomic gRPC client abstractions for Unary and Streaming RPCs.
// Supports native gRPC over HTTP/2 & HTTP/3 and gRPC-Web (binary and text).
namespace wing_grpc;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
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
import .server_dispatch_internal;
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

struct ClientKeepaliveConfig {
    ping_interval_ms: i64 = 0,
    ping_timeout_ms:  i64 = 0,
}

const DEFAULT_KEEPALIVE_PING_TIMEOUT_MS: i64 = 20000;
const SEND_WINDOW_STALL_TIMEOUT_NS:      u64 = 300000000000;

struct CallConfig {
    service:              u8[..128]             = [],
    method:               u8[..128]             = [],
    timeout_ms:           u64                   = 0,
    is_web:               bool                  = false,
    is_web_text:          bool                  = false,
    use_compression:      bool                  = false,
    compression_encoding: u8[..16]              = [],
    metadata:             Metadata[..16]        = [],
    keepalive:            ClientKeepaliveConfig = ClientKeepaliveConfig { .. },
}

fn new_call_config(service: const u8[:], method: const u8[:]) -> CallConfig {
    var cfg = CallConfig { .. };
    guard grpc_internal::is_valid_path_segment(service)
        && grpc_internal::is_valid_path_segment(method)
        && cfg.service.try_set(service)
        && cfg.method.try_set(method) else {
        return CallConfig { .. };
    }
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

fn resolve_client_compression(use_comp: bool, comp_enc: const u8[:]) -> const u8[:], bool {
    let trimmed = comp_enc.trim_lws();
    if trimmed.len > 0 && !trimmed.eq_ascii_fold("identity") {
        return trimmed, true;
    }
    if use_comp {
        return "gzip", true;
    }
    return "identity", false;
}

// Validates service, method, and compression encoding before building a client call.
// Returns Ok, InvalidArgument for malformed service/method, or Unimplemented for
// an unsupported compression encoding.
fn validate_call_config(cfg: const CallConfig&) -> StatusCode {
    guard grpc_internal::is_valid_path_segment(cfg.service[..])
        && grpc_internal::is_valid_path_segment(cfg.method[..]) else {
        return StatusCode.InvalidArgument;
    }
    let comp_enc, is_comp = resolve_client_compression(cfg.use_compression, cfg.compression_encoding[..]);
    guard !is_comp || grpc_internal::is_compressed_grpc_encoding(comp_enc) else {
        return StatusCode.Unimplemented;
    }
    return StatusCode.Ok;
}

// Builds a low-level HeaderMap for native HTTP/2 or HTTP/3 framing.
// Returns false and clears out_headers on invalid config or append failure.
// Defense(grpc-path-cap): Sizes path_buf to u8[..288] (max 258 bytes for two 128-byte segments
// plus slashes) so oversized names cannot abort.
fn build_request_headers(
    cfg:         const CallConfig&,
    host:        const u8[:],
    scheme:      const u8[:],
    out_headers: http::HeaderMap&,
) -> bool {
    guard validate_call_config(cfg) == StatusCode.Ok else { return false; }
    out_headers.reset_for_keep_alive();
    var committed = false;
    defer if !committed { out_headers.reset_for_keep_alive(); };

    guard out_headers.append_header(":method", "POST")
        && out_headers.append_header(":scheme", scheme) else { return false; }

    var path_buf: u8[..288] = [];
    path_buf.push('/');
    path_buf.append(cfg.service[..]);
    path_buf.push('/');
    path_buf.append(cfg.method[..]);
    guard out_headers.append_header(":path", path_buf[..])
        && out_headers.append_header(":authority", host) else { return false; }
    guard grpc_internal::append_call_content_type_headers(cfg, out_headers) else { return false; }
    guard out_headers.append_header("te", "trailers") else { return false; }

    if cfg.timeout_ms > 0 {
        var timeout_buf: u8[..32] = [];
        encode_timeout(cfg.timeout_ms, timeout_buf);
        guard out_headers.append_header(rfc::HEADER_GRPC_TIMEOUT, timeout_buf[..]) else { return false; }
    }

    let comp_enc, is_comp = resolve_client_compression(cfg.use_compression, cfg.compression_encoding[..]);
    if is_comp {
        guard out_headers.append_header(rfc::HEADER_GRPC_ENCODING, comp_enc) else { return false; }
    }
    guard out_headers.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, "identity,gzip,deflate,zstd") else {
        return false;
    }
    guard grpc_internal::append_call_metadata_headers(cfg, out_headers) else { return false; }
    committed = true;
    return true;
}

// Builds a high-level Client Request object for dispatch through Session / Client.
// Returns false and clears url, headers, and body if config validation, LPM encoding,
// or compression fails.
fn try_build_http_request(
    cfg:            const CallConfig&,
    base_url:       const u8[:],
    serialized_msg: const u8[:],
    out_req:        http::Request&,
) -> bool {
    var committed = false;
    defer if !committed {
        out_req.url.clear();
        out_req.headers.clear();
        out_req.presence_mask = 0;
        out_req.body.clear();
    };
    guard validate_call_config(cfg) == StatusCode.Ok else { return false; }
    guard out_req.method.try_set("POST") else { return false; }
    out_req.timeout = cfg.timeout_ms as! i64;

    guard out_req.url.try_set(base_url) else { return false; }
    let need_slash = block {
        let u = out_req.url[..];
        guard u.len > 0 else { break true; }
        let last_idx = u.len - 1;
        guard last_idx >= 0 && last_idx < u.len else { break true; }
        break u[last_idx] != '/';
    };
    if need_slash {
        guard out_req.url.try_push('/') else { return false; }
    }
    guard out_req.url.try_append(cfg.service[..]) &&
        out_req.url.try_push('/') &&
        out_req.url.try_append(cfg.method[..]) else {
        return false;
    }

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
        guard try_encode_lpm(serialized_msg, raw_lpm, is_comp, comp_enc) else {
            return false;
        }
        core::base64_encode(raw_lpm[..], out_req.body);
        committed = true;
        return true;
    }
    guard try_encode_lpm(serialized_msg, out_req.body, is_comp, comp_enc) else {
        return false;
    }
    committed = true;
    return true;
}

// Builds a high-level Client Request object for dispatch through Session / Client.
fn build_http_request(
    cfg:            const CallConfig&,
    base_url:       const u8[:],
    serialized_msg: const u8[:],
    out_req:        http::Request&,
) {
    if !try_build_http_request(cfg, base_url, serialized_msg, out_req) {
        out_req.headers.clear();
        out_req.body.clear();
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
// Invariant(grpc-status-parse): Returns 2 (Unknown) on empty or non-numeric grpc-status strings
// so malformed error statuses cannot masquerade as 0 (Ok).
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
    guard grpc_internal::prepare_unary_call_request(cfg, base_url, request_msg, out_resp, req) else {
        return false;
    }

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
    is_web:               bool                  = false,
    use_compression:      bool                  = false,
    compression_encoding: u8[..16]              = [],
    recv_encoding:        u8[..32]              = [],
    max_message_size:     u32                   = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE,
    timeout_ms:           u64                   = 0,
    keepalive:            ClientKeepaliveConfig = ClientKeepaliveConfig { .. },
}

struct ClientStream {
    stream_id:             u32                   = 0,
    is_active:             bool                  = true,
    is_web:                bool                  = false,
    use_compression:       bool                  = false,
    compression_encoding:  u8[..16]              = [],
    recv_encoding:         u8[..32]              = [],
    conn_id:               i32                   = -1,
    hpack_idx:             i32                   = -1,
    deadline_mono_ns:      u64                   = 0,
    timeout_ms:            u64                   = 0,
    keepalive:             ClientKeepaliveConfig = ClientKeepaliveConfig { .. },
    last_rx_mono_ns:       u64                   = 0,
    ping_sent_mono_ns:     u64                   = 0,
    ping_deadline_mono_ns: u64                   = 0,
    ping_in_flight:        bool                  = false,
    ping_opaque:           u8[8]                 = [0; 8],
    ping_seq:              u64                   = 0,
    max_frame_size:        u32                   = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    stream_send_window:    i64                   = rfc::H2_DEFAULT_WINDOW_SIZE,
    pending_conn_wu:       u32                   = 0,
    pending_stream_wu:     u32                   = 0,
    send_closed:           bool                  = false,
    recv_closed:           bool                  = false,
    got_headers:           bool                  = false,
    got_wire_status:       bool                  = false,
    cancelled:             bool                  = false,
    rst_sent:              bool                  = false,
    retire_conn:           bool                  = false,
    await_cont:            bool                  = false,
    cont_hdr:              http2::FrameHeader    = http2::FrameHeader { .. },
    cont_buf:              u8[..65536]           = [],
    rx_buf:                u8[..65536]           = [],
    response_headers:      http::HeaderMap       = http::HeaderMap { .. },
    trailers:              http::HeaderMap       = http::HeaderMap { .. },
    status:                StatusCode            = StatusCode.Ok,
    status_message:        u8[..256]             = [],
    details:               ErrorDetail[..4]      = [],
    parser:                StreamParser          = StreamParser { .. },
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
        timeout_ms:           opts.timeout_ms,
        keepalive:            opts.keepalive,
        last_rx_mono_ns:      core::as_nanos(core::monotonic_now()),
        parser:               new_stream_parser(opts.max_message_size),
        ..
    };
    grpc_internal::apply_client_stream_compression(
        stream, opts.use_compression, opts.compression_encoding[..],
    );
    return stream;
}

// Serializes an outbound message into wire LPM format for streaming send, returning false on encode error.
fn try_write_stream_message<B>(stream: ClientStream&, payload: const u8[:], out: B&) -> bool {
    guard stream.is_active && stream.status == StatusCode.Ok else { return false; }
    let enc, is_comp = resolve_client_compression(stream.use_compression, stream.compression_encoding[..]);
    return try_encode_lpm(payload, out, is_comp, enc);
}

// Serializes an outbound message into wire LPM format for streaming send.
fn write_stream_message<B>(stream: ClientStream&, payload: const u8[:], out: B&) {
    guard stream.is_active && stream.status == StatusCode.Ok else { return; }
    if !try_write_stream_message(stream, payload, out) {
        stream.status = StatusCode.Unimplemented;
    }
}

// Feeds an inbound raw network or HTTP/2 DATA frame chunk into the stream parser.
fn feed_stream_chunk(stream: ClientStream&, chunk: const u8[:]) -> bool {
    return stream.parser.feed(chunk);
}

// Reads the next completed inbound message from the stream.
fn read_stream_message<B>(stream: ClientStream&, out: B&, out_compressed: bool&) -> bool {
    guard stream.parser.next_message(out, out_compressed) else { return false; }
    let comp_st = validate_recv_compression(out_compressed, stream.recv_encoding[..], false);
    guard comp_st == StatusCode.Ok else {
        stream.parser.has_error = true;
        stream.status = comp_st;
        stream.is_active = false;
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
        let ok_dec, dec_st = grpc_internal::decompress_grpc_payload(
            out[..], stream.recv_encoding[..], max_sz, decomp_buf,
        );
        out.clear();
        guard ok_dec else {
            stream.parser.has_error = true;
            stream.status = dec_st;
            stream.is_active = false;
            return false;
        }
        guard out.try_append(decomp_buf[..]) else {
            stream.parser.has_error = true;
            stream.status = StatusCode.ResourceExhausted;
            stream.is_active = false;
            out.clear();
            return false;
        }
    }
    return true;
}

// ---- Live HTTP/2 Streaming Session Helpers -------------------------------

// Result of a single non-fatal-capable HTTP/2 read poll inside read_client_h2_step.
// Callers continue polling on IdleTimeout (preserving streams with no deadline) and abort on Error.
enum ClientReadStepStatus {
    // Bytes were received, appended to stream.rx_buf, and drained through HTTP/2 framing.
    Ok,
    // recv_slice timed out before deadline_mono_ns elapsed; keepalive PING may have been sent.
    // Long-lived streams should continue polling rather than closing.
    IdleTimeout,
    // Deadline exceeded, transport/EOF error, keepalive PING send failure, or H2 framing error.
    // Some H2 framing paths (for example, unexpected CONTINUATION) return Error while leaving
    // stream.status as Ok; receive callers must finalize failure status (mark_client_stream_recv_failed
    // maps Ok to Internal, not Unavailable).
    Error,
}

const MAX_GRPC_CLI_MUX_DECODED_HDRS: i64 = 128;

struct GrpcClientMuxHeaderAsm {
    await_cont:            bool        = false,
    cont_stream_id:        u32         = 0,
    cont_flags:            u8          = 0,
    cont_buf:              u8[..65536] = [],
    last_rx_mono_ns:       u64         = 0,
    ping_sent_mono_ns:     u64         = 0,
    ping_deadline_mono_ns: u64         = 0,
    ping_in_flight:        bool        = false,
    ping_opaque:           u8[8]       = [0; 8],
    ping_seq:              u64         = 0,
}

struct GrpcClientMuxDecodedHdr {
    hpack_idx: i16                  = -1,
    stream_id: u32                  = 0,
    flags:     u8                   = 0,
    pseudo:    http2::PseudoHeaders = http2::PseudoHeaders { .. },
    hdrs:      http::HeaderMap      = http::HeaderMap { .. },
}

const MAX_GRPC_CLI_MUX_SEEN_HDRS: i64 = 256;

struct GrpcClientMuxSeenHdr {
    hpack_idx: i16 = -1,
    stream_id: u32 = 0,
}

var g_grpc_cli_mux_hdr_asm: GrpcClientMuxHeaderAsm[>..]  = [];
var g_grpc_cli_mux_decoded: GrpcClientMuxDecodedHdr[>..] = [];
var g_grpc_cli_mux_seen:    GrpcClientMuxSeenHdr[>..]    = [];

inline fn cli_mux_mark_headers_seen(hpack_idx: i32, stream_id: u32) {
    guard hpack_idx >= 0 && stream_id > 0 else { return; }
    let slot16 = hpack_idx as i16;
    for &s in g_grpc_cli_mux_seen {
        if s.hpack_idx == slot16 && s.stream_id == stream_id { return; }
        if s.hpack_idx < 0 {
            s.hpack_idx = slot16;
            s.stream_id = stream_id;
            return;
        }
    }
    guard g_grpc_cli_mux_seen.len < MAX_GRPC_CLI_MUX_SEEN_HDRS else { return; }
    g_grpc_cli_mux_seen.push(GrpcClientMuxSeenHdr {
        hpack_idx: slot16,
        stream_id: stream_id,
    });
}

inline fn cli_mux_headers_seen(hpack_idx: i32, stream_id: u32) -> bool {
    guard hpack_idx >= 0 && stream_id > 0 else { return false; }
    let slot16 = hpack_idx as i16;
    for &s in g_grpc_cli_mux_seen {
        if s.hpack_idx < 0 { break; }
        if s.hpack_idx == slot16 && s.stream_id == stream_id { return true; }
    }
    for &e in g_grpc_cli_mux_decoded {
        if e.hpack_idx == slot16 && e.stream_id == stream_id && e.pseudo.has_status {
            let st = e.pseudo.status;
            if !(st >= rfc::STATUS_CONTINUE && st < rfc::STATUS_OK &&
                st != rfc::STATUS_SWITCHING_PROTOCOLS) {
                return true;
            }
        }
    }
    return false;
}

inline fn cli_mux_hdr_slot_idle(asm: const GrpcClientMuxHeaderAsm&) -> bool {
    return !asm.await_cont && !asm.ping_in_flight;
}

// Compacts free entries in g_grpc_cli_mux_decoded and shrinks trailing idle header assembly slots.
fn trim_cli_mux_headers() {
    var w: i64 = 0;
    for i in g_grpc_cli_mux_decoded.len {
        guard i < g_grpc_cli_mux_decoded.len && w <= i else { break; }
        if g_grpc_cli_mux_decoded[i].hpack_idx >= 0 {
            if w != i {
                g_grpc_cli_mux_decoded[w] = g_grpc_cli_mux_decoded[i];
            }
            w += 1;
        }
    }
    if w == 0 {
        g_grpc_cli_mux_decoded.clear();
    } else if w < g_grpc_cli_mux_decoded.len {
        g_grpc_cli_mux_decoded.resize(w);
    }
    var asm_len = g_grpc_cli_mux_hdr_asm.len;
    while asm_len > 0 && cli_mux_hdr_slot_idle(g_grpc_cli_mux_hdr_asm[asm_len - 1]) {
        asm_len -= 1;
    }
    if asm_len == 0 {
        g_grpc_cli_mux_hdr_asm.clear();
    } else if asm_len < g_grpc_cli_mux_hdr_asm.len {
        g_grpc_cli_mux_hdr_asm.resize(asm_len);
    }
}

inline fn ensure_cli_mux_hdr_slot(hpack_idx: i32) -> i64 {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS else { return -1; }
    while g_grpc_cli_mux_hdr_asm.len <= hpack_idx {
        g_grpc_cli_mux_hdr_asm.push(GrpcClientMuxHeaderAsm { .. });
    }
    return hpack_idx;
}

inline fn reset_cli_mux_hpack_headers(hpack_idx: i32, stream_id: u32 = 0) {
    let slot_i: i64 = hpack_idx;
    if stream_id == 0 && slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
        let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
        asm.await_cont = false;
        asm.cont_stream_id = 0;
        asm.cont_flags = 0;
        asm.cont_buf.clear();
        asm.last_rx_mono_ns = 0;
        asm.ping_sent_mono_ns = 0;
        asm.ping_deadline_mono_ns = 0;
        asm.ping_in_flight = false;
        asm.ping_opaque = [0; 8];
        asm.ping_seq = 0;
    }
    for &entry in g_grpc_cli_mux_decoded {
        guard entry.hpack_idx >= 0 else { continue; }
        if entry.hpack_idx == (hpack_idx as i16) && (stream_id == 0 || entry.stream_id == stream_id) {
            entry = GrpcClientMuxDecodedHdr { .. };
        }
    }
    var seen_w: i64 = 0;
    for i in g_grpc_cli_mux_seen.len {
        guard i < g_grpc_cli_mux_seen.len && seen_w <= i else { break; }
        let s = g_grpc_cli_mux_seen[i];
        if s.hpack_idx >= 0 && !(s.hpack_idx == (hpack_idx as i16) &&
            (stream_id == 0 || s.stream_id == stream_id)) {
            if seen_w != i { g_grpc_cli_mux_seen[seen_w] = s; }
            seen_w += 1;
        }
    }
    if seen_w == 0 {
        g_grpc_cli_mux_seen.clear();
    } else if seen_w < g_grpc_cli_mux_seen.len {
        g_grpc_cli_mux_seen.resize(seen_w);
    }
    trim_cli_mux_headers();
}

inline fn push_cli_mux_decoded_hdr(
    hpack_idx: i32,
    stream_id: u32,
    flags:     u8,
    pseudo:    const http2::PseudoHeaders&,
    hdrs:      const http::HeaderMap&,
) -> bool {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 else {
        return false;
    }
    for &entry in g_grpc_cli_mux_decoded {
        if entry.hpack_idx < 0 {
            entry = GrpcClientMuxDecodedHdr {
                hpack_idx: hpack_idx as i16,
                stream_id: stream_id,
                flags:     flags,
                pseudo:    pseudo,
                hdrs:      hdrs,
            };
            return true;
        }
    }
    guard g_grpc_cli_mux_decoded.len < MAX_GRPC_CLI_MUX_DECODED_HDRS else { return false; }
    g_grpc_cli_mux_decoded.push(GrpcClientMuxDecodedHdr {
        hpack_idx: hpack_idx as i16,
        stream_id: stream_id,
        flags:     flags,
        pseudo:    pseudo,
        hdrs:      hdrs,
    });
    return true;
}

inline fn pop_cli_mux_decoded_hdr(
    hpack_idx:  i32,
    stream_id:  u32,
    out_flags:  u8&,
    out_pseudo: http2::PseudoHeaders&,
    out_hdrs:   http::HeaderMap&,
) -> bool {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 else {
        return false;
    }
    for &entry in g_grpc_cli_mux_decoded {
        if entry.hpack_idx == (hpack_idx as i16) && entry.stream_id == stream_id {
            out_flags = entry.flags;
            out_pseudo = entry.pseudo;
            out_hdrs = entry.hdrs;
            entry = GrpcClientMuxDecodedHdr { .. };
            trim_cli_mux_headers();
            return true;
        }
    }
    return false;
}

inline fn is_deadline_ns_exceeded(deadline_mono_ns: u64) -> bool {
    guard deadline_mono_ns > 0 else { return false; }
    return core::as_nanos(core::monotonic_now()) > deadline_mono_ns;
}

inline fn is_client_stream_deadline_exceeded(stream: const ClientStream&) -> bool {
    return is_deadline_ns_exceeded(stream.deadline_mono_ns);
}

fn calc_remaining_deadline_ms(deadline_mono_ns: u64) -> u32, bool {
    guard deadline_mono_ns > 0 else { return 0, true; }
    let now_ns = core::as_nanos(core::monotonic_now());
    guard now_ns <= deadline_mono_ns else { return 0, false; }
    let rem_ns = deadline_mono_ns - now_ns;
    let rem_ms = max(1, goose_core::add_sat_u64(rem_ns, 999999) / 1000000);
    return min(rem_ms, 0xFFFFFFFF) as u32, true;
}

fn calc_stream_step_timeout_ms(stream: const ClientStream&, fallback_ms: u32 = 5000) -> u32, bool {
    guard stream.deadline_mono_ns > 0 else { return fallback_ms, true; }
    let rem_ms, ok = calc_remaining_deadline_ms(stream.deadline_mono_ns);
    guard ok else { return 0, false; }
    return min(rem_ms, fallback_ms), true;
}

inline fn encode_client_stream_headers<B>(
    cfg:          const CallConfig&,
    url_val:      const url::Url&,
    is_https:     bool,
    enc_dt:       http2::DynamicTable&,
    stream_id:    u32,
    send_preface: bool,
    out:          B&,
) -> bool {
    var hdrs = http::HeaderMap { .. };
    var host_buf: u8[..300] = [];
    url::format_outgoing_host(url_val, host_buf);
    let scheme_str: const u8[:] = if is_https { "https" } else { "http" };
    var pseudo = http2::PseudoHeaders {
        has_method: true, has_scheme: true, has_authority: true, has_path: true, ..
    };
    var path_buf: u8[..512] = [];
    let target_path = url_val.pathname();
    guard target_path.len > 0 && path_buf.try_set(target_path) else { return false; }
    let target_query = url_val.search();
    if target_query.len > 0 { guard path_buf.try_append(target_query) else { return false; } }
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
        let sid = goose_core::read_be_u16(payload, off);
        let sval = goose_core::read_be_u32(payload, off + 2);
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
            guard delta <= 0 || stream.stream_send_window <= rfc::H2_MAX_WINDOW_SIZE - delta else {
                return false;
            }
            let next_sw = if delta < 0 && stream.stream_send_window < goose_core::I64_MIN - delta {
                goose_core::I64_MIN
            } else {
                stream.stream_send_window + delta
            };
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

inline fn ack_client_keepalive_ping(stream: ClientStream&, payload: const u8[:]) {
    if stream.hpack_idx >= 0 {
        let slot_i = ensure_cli_mux_hdr_slot(stream.hpack_idx);
        if slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
            let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
            if asm.ping_in_flight && payload == asm.ping_opaque[..] {
                asm.ping_in_flight = false;
                asm.ping_sent_mono_ns = 0;
                asm.ping_deadline_mono_ns = 0;
            }
        }
    }
    if stream.ping_in_flight && payload == stream.ping_opaque[..] {
        stream.ping_in_flight = false;
        stream.ping_sent_mono_ns = 0;
        stream.ping_deadline_mono_ns = 0;
    }
}

inline fn handle_client_h2_ctrl_frame(
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    stream:  ClientStream&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        if (hdr.flags & rfc::H2_FLAG_ACK) != 0 { return hdr.length == 0; }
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
        ack_client_keepalive_ping(stream, payload);
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return false; }
        if hdr.stream_id == 0 {
            let next_cw = goose_core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_cw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            conn.h2_peer_conn_send_window = next_cw;
        } else if hdr.stream_id == stream.stream_id {
            let next_sw = goose_core::add_sat_i64(stream.stream_send_window, inc);
            guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            stream.stream_send_window = next_sw;
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        conn.no_new_exchanges = true;
        stream.retire_conn = true;
        guard payload.len >= 8 else { return false; }
        let last_sid = goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        let err_code = goose_core::read_be_u32(payload, 4);
        if last_sid < stream.stream_id {
            // RFC 9113 Section 6.8: GOAWAY - Graceful NO_ERROR on unprocessed streams maps to Unavailable.
            stream.status = if err_code == rfc::H2_ERR_NO_ERROR {
                StatusCode.Unavailable
            } else {
                h2_error_to_status(err_code)
            };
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
    cli_mux_mark_headers_seen(stream.hpack_idx, stream.stream_id);
    http::copy_headers(hdrs, stream.response_headers);
    stream.response_headers.status_code = pseudo.status;
    let enc_hdr = hdrs.get_header(rfc::HEADER_GRPC_ENCODING).trim_lws();
    if enc_hdr.len > 0 {
        let _ = stream.recv_encoding.try_set(enc_hdr);
    }
    guard is_end else { return true; }
    stream.got_wire_status = true;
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

inline fn apply_decoded_client_stream_headers(
    hdr_flags: u8,
    pseudo:    const http2::PseudoHeaders&,
    hdrs:      const http::HeaderMap&,
    stream:    ClientStream&,
) -> bool {
    if !stream.got_headers {
        return apply_client_stream_initial_headers(hdr_flags, pseudo, hdrs, stream);
    }

    let is_end = (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard is_end else { return false; }
    stream.got_wire_status = true;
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

fn mark_client_stream_recv_failed(conn: net::PooledConnection&, stream: ClientStream&) {
    // Defense(conn-retire-on-recv-err): Any receive failure (EOF, socket error, CONTINUATION or
    // framing error, control/window-update failure, or HPACK desync) can leave the connection
    // closed, desynchronized, or with await_cont set on the shared hpack_idx slot. Setting
    // recv_closed = true would otherwise let close_client_stream release a half-closed stream.
    stream.retire_conn = true;
    conn.no_new_exchanges = true;
    stream.is_active = false;
    stream.recv_closed = true;
    if stream.status == StatusCode.Ok {
        stream.status = StatusCode.Internal;
    }
}

inline fn dispatch_assembled_client_h2_headers(
    conn:       net::PooledConnection&,
    target_sid: u32,
    hdr_flags:  u8,
    frag:       const u8[:],
    dec_dt:     http2::DynamicTable&,
    stream:     ClientStream&,
) -> bool {
    let is_trailer_block = if target_sid == stream.stream_id {
        stream.got_headers
    } else {
        cli_mux_headers_seen(stream.hpack_idx, target_sid)
    };
    var pseudo = http2::PseudoHeaders { is_trailer: is_trailer_block, .. };
    var hdrs = http::HeaderMap { .. };
    let derr = wire::decode_hpack_to_map(dec_dt, frag, pseudo, hdrs, 65535, true);
    guard derr == rfc::H2_ERR_NO_ERROR else {
        mark_client_stream_recv_failed(conn, stream);
        return false;
    }
    if target_sid == stream.stream_id {
        return apply_decoded_client_stream_headers(hdr_flags, pseudo, hdrs, stream);
    }
    return push_cli_mux_decoded_hdr(stream.hpack_idx, target_sid, hdr_flags, pseudo, hdrs);
}

fn process_client_h2_headers_or_cont(
    conn:    net::PooledConnection&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    dec_dt:  http2::DynamicTable&,
    stream:  ClientStream&,
) -> bool, bool {
    if stream.hpack_idx >= 0 {
        let slot_i = ensure_cli_mux_hdr_slot(stream.hpack_idx);
        guard slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len else { return false, true; }
        let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
        if asm.await_cont {
            guard hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == asm.cont_stream_id else {
                return false, true;
            }
            guard goose_core::add_sat_i64(asm.cont_buf.len, payload.len) <= 65536
                && asm.cont_buf.try_append(payload) else {
                return false, true;
            }
            if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
                return true, true;
            }
            asm.await_cont = false;
            let ok_dec = dispatch_assembled_client_h2_headers(
                conn, asm.cont_stream_id, asm.cont_flags, asm.cont_buf[..], dec_dt, stream,
            );
            asm.cont_stream_id = 0;
            asm.cont_flags = 0;
            asm.cont_buf.clear();
            trim_cli_mux_headers();
            return ok_dec, true;
        }
    }
    guard hdr.frame_type != rfc::H2_FRAME_CONTINUATION else { return false, true; }
    guard hdr.frame_type == rfc::H2_FRAME_HEADERS else { return true, false; }
    let frag, ferr = http2::extract_headers_frame_payload(hdr, payload);
    guard ferr == rfc::H2_ERR_NO_ERROR else { return false, true; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        guard stream.hpack_idx >= 0 else { return false, true; }
        let slot_i = ensure_cli_mux_hdr_slot(stream.hpack_idx);
        guard slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len else { return false, true; }
        let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
        asm.cont_buf.clear();
        guard asm.cont_buf.try_append(frag) else { return false, true; }
        asm.cont_stream_id = hdr.stream_id;
        asm.cont_flags = hdr.flags;
        asm.await_cont = true;
        return true, true;
    }
    return dispatch_assembled_client_h2_headers(conn, hdr.stream_id, hdr.flags, frag, dec_dt, stream), true;
}

inline fn process_client_h2_stream_frame(
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    dec_dt:  http2::DynamicTable&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    stream:  ClientStream&,
) -> bool {
    let ok_h, handled_h = process_client_h2_headers_or_cont(conn, hdr, payload, dec_dt, stream);
    if handled_h { return ok_h; }
    if hdr.stream_id == 0 ||
        (hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == stream.stream_id) {
        return handle_client_h2_ctrl_frame(hdr, payload, conn, enc_dt, stream);
    }
    if hdr.stream_id != stream.stream_id {
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && payload.len == 4 {
            let inc = (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
            guard inc > 0 else { return false; }
            client_internal::mux_add_stream_window(stream.hpack_idx, hdr.stream_id, inc);
            return true;
        }
        return client_internal::mux_queue_other_stream_frame(stream.hpack_idx, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        guard payload.len >= 4 else { return false; }
        let rst_code = goose_core::read_be_u32(payload, 0);
        stream.status = h2_error_to_status(rst_code);
        stream.recv_closed = true;
        stream.is_active = false;
        return false;
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        guard stream.got_headers else { return false; }
        let d_slice, derr = http2::extract_padded_frame_payload(hdr, payload);
        guard derr == rfc::H2_ERR_NO_ERROR else { return false; }
        if d_slice.len > 0 {
            guard stream.parser.feed(d_slice) else { return false; }
        }
        if hdr.length > 0 {
            stream.pending_conn_wu = goose_core::add_sat_u32(stream.pending_conn_wu, hdr.length);
            stream.pending_stream_wu = goose_core::add_sat_u32(stream.pending_stream_wu, hdr.length);
        }
        if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
            if !stream.got_wire_status && stream.status == StatusCode.Ok {
                let st = stream.response_headers.status_code;
                stream.status = status_from_http(if st > 0 { st } else { 200 });
            }
            stream.recv_closed = true;
            stream.is_active = false;
        }
        return flush_client_h2_window_updates(conn, stream);
    }
    return true;
}

inline fn drain_queued_cli_mux_headers(stream: ClientStream&, initial_only: bool) -> bool {
    var q_flags: u8 = 0;
    var q_pseudo = http2::PseudoHeaders { .. };
    var q_hdrs = http::HeaderMap { .. };
    for _ in 16 {
        if initial_only && stream.got_headers { return true; }
        if stream.recv_closed { return true; }
        guard pop_cli_mux_decoded_hdr(stream.hpack_idx, stream.stream_id, q_flags, q_pseudo, q_hdrs) else {
            return true;
        }
        guard apply_decoded_client_stream_headers(q_flags, q_pseudo, q_hdrs, stream) else {
            return false;
        }
    }
    return true;
}

inline fn take_mux_raw_rx_into_stream(stream: ClientStream&) -> bool {
    guard stream.hpack_idx >= 0 && stream.rx_buf.len == 0 else { return true; }
    return client_internal::mux_raw_rx_take_all(stream.hpack_idx, stream.rx_buf);
}

inline fn drain_stream_rx_buf_frames(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool {
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..16384] = [];
    for _ in 128 {
        let ready, ok_pop = client_internal::try_pop_buffered_h2_frame(stream.rx_buf, hdr, pay);
        guard ok_pop else { return false; }
        if !ready { break; }
        // Invariant(grpc-mux-drain-siblings): After END_STREAM closes this stream, keep draining
        // trailing sibling-stream and control frames out of rx_buf so they are not stranded; credit
        // any skipped same-stream DATA bytes toward the connection-level receive window.
        let skip_same = stream.recv_closed && hdr.stream_id == stream.stream_id &&
            hdr.frame_type != rfc::H2_FRAME_CONTINUATION;
        if skip_same {
            if hdr.frame_type == rfc::H2_FRAME_DATA && hdr.length > 0 {
                let max_add = min(hdr.length, 0xFFFFFFFF - stream.pending_conn_wu);
                stream.pending_conn_wu += max_add;
            }
            continue;
        }
        guard process_client_h2_stream_frame(conn, enc_dt, dec_dt, hdr, pay[..], stream) else {
            return false;
        }
    }
    return true;
}

fn drain_buffered_client_h2_frames(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool, bool {
    guard drain_queued_cli_mux_headers(stream, true) else { return false, true; }
    guard drain_stream_rx_buf_frames(conn, enc_dt, dec_dt, stream) else { return false, true; }
    // Invariant(grpc-mux-drain-order): Pop and process older complete queued frames before
    // taking any handed-off raw tail into rx_buf so a partial frame cannot eat another frame's bytes.
    if !stream.recv_closed && stream.rx_buf.len == 0 {
        guard client_internal::mux_pop_frames_for_stream(stream.hpack_idx, stream.stream_id, stream.rx_buf) else {
            return false, true;
        }
        guard drain_stream_rx_buf_frames(conn, enc_dt, dec_dt, stream) else { return false, true; }
    }
    if stream.rx_buf.len == 0 {
        guard take_mux_raw_rx_into_stream(stream) else { return false, true; }
        if stream.rx_buf.len > 0 {
            guard drain_stream_rx_buf_frames(conn, enc_dt, dec_dt, stream) else { return false, true; }
        }
    }
    guard drain_queued_cli_mux_headers(stream, false) else { return false, true; }
    return true, stream.recv_closed;
}

inline fn client_keepalive_timeout_ns(stream: const ClientStream&) -> u64 {
    let tmo_ms = if stream.keepalive.ping_timeout_ms > 0 {
        stream.keepalive.ping_timeout_ms
    } else {
        DEFAULT_KEEPALIVE_PING_TIMEOUT_MS
    };
    return goose_core::mul_sat_u64(tmo_ms as u64, 1000000);
}

fn client_keepalive_effective_state(stream: const ClientStream&) -> bool, u64, u64 {
    let fallback_dl = goose_core::add_sat_u64(stream.ping_sent_mono_ns, client_keepalive_timeout_ns(stream));
    var in_fl = stream.ping_in_flight;
    var ping_dl = if stream.ping_deadline_mono_ns > 0 { stream.ping_deadline_mono_ns } else { fallback_dl };
    var last_rx = stream.last_rx_mono_ns;
    let slot_i: i64 = stream.hpack_idx;
    if slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
        let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
        last_rx = max(asm.last_rx_mono_ns, last_rx);
        if asm.ping_in_flight {
            in_fl = true;
            ping_dl = if asm.ping_deadline_mono_ns > 0 {
                asm.ping_deadline_mono_ns
            } else {
                goose_core::add_sat_u64(asm.ping_sent_mono_ns, client_keepalive_timeout_ns(stream))
            };
        }
    }
    return in_fl, ping_dl, last_rx;
}

inline fn client_keepalive_record_rx(stream: ClientStream&, now_ns: u64) {
    stream.last_rx_mono_ns = now_ns;
    if stream.hpack_idx >= 0 {
        let slot_i = ensure_cli_mux_hdr_slot(stream.hpack_idx);
        if slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
            g_grpc_cli_mux_hdr_asm[slot_i].last_rx_mono_ns = now_ns;
        }
    }
}

inline fn is_client_keepalive_ping_expired(stream: const ClientStream&) -> bool {
    let in_fl, ping_dl, _ = client_keepalive_effective_state(stream);
    return in_fl && core::as_nanos(core::monotonic_now()) >= ping_dl;
}

inline fn client_stream_keepalive_timeout_ms(
    stream:      const ClientStream&,
    fallback_ms: u32,
) -> u32 {
    let cap_ms = max(1, fallback_ms as u64);
    let interval_ms = stream.keepalive.ping_interval_ms;
    guard interval_ms > 0 else { return cap_ms as u32; }
    let now_ns = core::as_nanos(core::monotonic_now());
    let in_fl, ping_dl, last_rx = client_keepalive_effective_state(stream);
    if in_fl {
        // Defense(grpc-ka-nonblocking-poll): Never return 0 to recv_slice because blocking TCP
        // sockets treat timeout_ms == 0 as an unbounded recv(); 1 ms polls buffered PING ACKs first.
        guard now_ns < ping_dl else { return 1; }
        let rem_ms = max(1, (ping_dl - now_ns + 999999) / 1000000);
        return min(rem_ms, cap_ms) as u32;
    }
    let int_ns = goose_core::mul_sat_u64(interval_ms as u64, 1000000);
    let next_ping = goose_core::add_sat_u64(last_rx, int_ns);
    if now_ns >= next_ping { return 1; }
    let rem_ms = max(1, (next_ping - now_ns + 999999) / 1000000);
    return min(rem_ms, cap_ms) as u32;
}

inline fn maybe_send_client_keepalive_ping(
    conn:   net::PooledConnection&,
    stream: ClientStream&,
) -> bool {
    let interval_ms = stream.keepalive.ping_interval_ms;
    guard interval_ms > 0 else { return true; }
    let now_ns = core::as_nanos(core::monotonic_now());
    let in_fl, ping_dl, last_rx = client_keepalive_effective_state(stream);
    if in_fl {
        return now_ns < ping_dl;
    }
    let int_ns = goose_core::mul_sat_u64(interval_ms as u64, 1000000);
    let next_ping = goose_core::add_sat_u64(last_rx, int_ns);
    guard now_ns >= next_ping else { return true; }

    var seq = goose_core::add_sat_u64(stream.ping_seq, 1);
    let slot_i = if stream.hpack_idx >= 0 { ensure_cli_mux_hdr_slot(stream.hpack_idx) } else { -1 };
    if slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
        seq = goose_core::add_sat_u64(max(g_grpc_cli_mux_hdr_asm[slot_i].ping_seq, stream.ping_seq), 1);
    }
    var ping_data: u8[8] = [0; 8];
    for i in 8 {
        ping_data[7 - i] = ((seq >> ((i as u64) * 8)) & 0xFF) as u8;
    }
    var ctrl: u8[..32] = [];
    guard wire::encode_ping_frame(ping_data, false, ctrl)
        && grpc_internal::send_transport_all(conn.transport, ctrl[..], stream.deadline_mono_ns) else {
        return false;
    }
    let next_ping_dl = goose_core::add_sat_u64(now_ns, client_keepalive_timeout_ns(stream));
    stream.ping_seq = seq;
    stream.ping_opaque = ping_data;
    stream.ping_sent_mono_ns = now_ns;
    stream.ping_deadline_mono_ns = next_ping_dl;
    stream.ping_in_flight = true;
    if slot_i >= 0 && slot_i < g_grpc_cli_mux_hdr_asm.len {
        let asm .= g_grpc_cli_mux_hdr_asm[slot_i];
        asm.ping_seq = seq;
        asm.ping_opaque = ping_data;
        asm.ping_sent_mono_ns = now_ns;
        asm.ping_deadline_mono_ns = next_ping_dl;
        asm.ping_in_flight = true;
    }
    return true;
}

fn drain_expired_keepalive_ack(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool {
    guard !stream.recv_closed && is_client_keepalive_ping_expired(stream) else { return true; }
    var scratch: u8[4096] = [0; 4096];
    for _ in 4 {
        let n = conn.transport.recv_slice(scratch[..], 1);
        guard n > 0 && n <= scratch.len && stream.rx_buf.try_append(scratch[..n]) else { break; }
        client_keepalive_record_rx(stream, core::as_nanos(core::monotonic_now()));
        let ok_d, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
        guard ok_d else { return false; }
        if stream.recv_closed || !is_client_keepalive_ping_expired(stream) { return true; }
    }
    stream.status = StatusCode.Unavailable;
    return false;
}

inline fn read_client_h2_step(
    conn:        net::PooledConnection&,
    enc_dt:      http2::DynamicTable&,
    dec_dt:      http2::DynamicTable&,
    stream:      ClientStream&,
    fallback_ms: u32 = 5000,
) -> ClientReadStepStatus {
    let ka_ms = client_stream_keepalive_timeout_ms(stream, fallback_ms);
    let rem_ms, ok_dl = calc_stream_step_timeout_ms(stream, ka_ms);
    if !ok_dl {
        stream.status = StatusCode.DeadlineExceeded;
        return ClientReadStepStatus.Error;
    }
    guard take_mux_raw_rx_into_stream(stream) else {
        stream.status = StatusCode.Internal;
        return ClientReadStepStatus.Error;
    }
    var scratch: u8[4096] = [0; 4096];
    let n = conn.transport.recv_slice(scratch[..], rem_ms);
    if n == -2 {
        if is_client_stream_deadline_exceeded(stream) {
            stream.status = StatusCode.DeadlineExceeded;
            return ClientReadStepStatus.Error;
        }
        if !maybe_send_client_keepalive_ping(conn, stream) {
            stream.status = StatusCode.Unavailable;
            return ClientReadStepStatus.Error;
        }
        // Invariant(grpc-idle-keepalive): Return IdleTimeout even when deadline_mono_ns == 0 so
        // long-lived streams without a deadline stay open across idle read slices.
        return ClientReadStepStatus.IdleTimeout;
    }
    guard n > 0 && n <= scratch.len && stream.rx_buf.try_append(scratch[..n]) else {
        if is_client_stream_deadline_exceeded(stream) {
            stream.status = StatusCode.DeadlineExceeded;
        } else if stream.status == StatusCode.Ok && !stream.recv_closed {
            stream.status = StatusCode.Unavailable;
        }
        return ClientReadStepStatus.Error;
    }
    client_keepalive_record_rx(stream, core::as_nanos(core::monotonic_now()));
    let ok_drain, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
    guard ok_drain && drain_expired_keepalive_ack(conn, enc_dt, dec_dt, stream) else {
        return ClientReadStepStatus.Error;
    }
    return ClientReadStepStatus.Ok;
}

inline fn clamp_session_budget_to_rem(cur_ms: i64, rem_ms: u32) -> i64 {
    let rem_i64 = rem_ms as i64;
    return if cur_ms > 0 { min(cur_ms, rem_i64) } else { rem_i64 };
}

// Opens a live multiplexed HTTP/2 client stream on `session` for unary, server, client, or bidi RPCs.
fn open_client_stream(
    session:    client::Session&,
    base_url:   const u8[:],
    cfg:        const CallConfig&,
    out_stream: ClientStream&,
) -> bool {
    guard validate_call_config(cfg) == StatusCode.Ok else { return false; }
    guard !cfg.is_web && !cfg.is_web_text else { return false; }

    var deadline_mono_ns = 0 as u64;
    if cfg.timeout_ms > 0 {
        let base_ns = core::as_nanos(core::monotonic_now());
        deadline_mono_ns = goose_core::add_sat_u64(base_ns, goose_core::mul_sat_u64(cfg.timeout_ms, 1000000));
    }

    var tmp_cfg = CallConfig {
        service:              cfg.service,
        method:               cfg.method,
        timeout_ms:           cfg.timeout_ms,
        is_web:               cfg.is_web,
        is_web_text:          cfg.is_web_text,
        use_compression:      cfg.use_compression,
        compression_encoding: cfg.compression_encoding,
        metadata:             cfg.metadata,
        keepalive:            cfg.keepalive,
    };
    var probe_req = http::new_request("POST", "");
    guard tmp_cfg.try_build_http_request(base_url, "", probe_req) else { return false; }

    let now_us = client::effective_clock_us(session);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    let now_ns = (core::as_nanos(core::monotonic_now()) as i64);
    var url_val = url::Url { .. };
    var proxy_url: u8[..256] = [];
    var proxy_chain = net::ProxyChain { .. };
    let url_err = client_internal::prepare_stream_url_and_proxy(
        session, probe_req, now_sec, url_val, proxy_url, proxy_chain,
    );
    guard http::ok(url_err) else { return false; }

    let rem_ms, ok_dl = calc_remaining_deadline_ms(deadline_mono_ns);
    guard ok_dl else { return false; }

    let saved_sess_tmo = session.timeout_ms;
    let saved_conn_tmo = session.connect_timeout_ms;
    let saved_tls_tmo = session.tls_handshake_timeout_ms;
    if deadline_mono_ns > 0 {
        session.timeout_ms = clamp_session_budget_to_rem(saved_sess_tmo, rem_ms);
        session.connect_timeout_ms = clamp_session_budget_to_rem(saved_conn_tmo, rem_ms);
        session.tls_handshake_timeout_ms = clamp_session_budget_to_rem(saved_tls_tmo, rem_ms);
    }
    let signal = client::AbortSignal { .. };
    let conn_id, dial_err = client_internal::acquire_stream_pooled_conn(
        session, probe_req, url_val, proxy_url[..], proxy_chain, now_sec, now_ms, now_ns, signal,
    );
    session.timeout_ms = saved_sess_tmo;
    session.connect_timeout_ms = saved_conn_tmo;
    session.tls_handshake_timeout_ms = saved_tls_tmo;
    guard conn_id >= 0 && http::ok(dial_err) else { return false; }

    guard !is_deadline_ns_exceeded(deadline_mono_ns) else {
        session.pool.close_pooled_connection(conn_id);
        return false;
    }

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
    if is_new {
        http2::reset_hpack_slot(hpack_idx);
        reset_cli_mux_hpack_headers(hpack_idx);
    }
    let enc_dt .= http2::hpack_enc_slot(hpack_idx);

    var wire_out: u8[..16384] = [];
    guard encode_client_stream_headers(
        cfg, url_val, url_val.is_secure_scheme(), enc_dt, sid, !conn.h2_preface_sent, wire_out,
    ) else { return false; }
    guard grpc_internal::send_transport_all(conn.transport, wire_out[..], deadline_mono_ns) else {
        return false;
    }

    conn.h2_preface_sent = true;
    let next_sid = goose_core::add_sat_u64(sid, 2);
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
        keepalive:            cfg.keepalive,
        ..
    });
    out_stream.conn_id = conn_id;
    out_stream.hpack_idx = hpack_idx;
    out_stream.stream_send_window = conn.h2_peer_initial_window_size;
    out_stream.deadline_mono_ns = deadline_mono_ns;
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
    guard stream.conn_id >= 0 && stream.stream_id > 0 else {
        stream.rst_sent = true;
        return true;
    }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        stream.retire_conn = true;
        return false;
    }
    var rst_buf: u8[..16] = [];
    guard wire::encode_rst_stream_frame(stream.stream_id, error_code, rst_buf) else {
        stream.retire_conn = true;
        return false;
    }
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        stream.retire_conn = true;
        return false;
    }
    let ok_tx = grpc_internal::send_transport_all(session.pool.conns[c_idx].transport, rst_buf[..]);
    if ok_tx {
        stream.rst_sent = true;
    } else {
        stream.retire_conn = true;
    }
    return ok_tx;
}

inline fn send_window_wait_deadline_ns(stream: const ClientStream&) -> u64 {
    if stream.deadline_mono_ns > 0 { return stream.deadline_mono_ns; }
    return goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), SEND_WINDOW_STALL_TIMEOUT_NS);
}

inline fn apply_queued_client_stream_window(stream: ClientStream&) -> bool {
    let q_wu = client_internal::mux_take_stream_window(stream.hpack_idx, stream.stream_id);
    guard q_wu > 0 else { return true; }
    guard stream.stream_send_window <= rfc::H2_MAX_WINDOW_SIZE - q_wu else {
        stream.status = StatusCode.Internal;
        stream.retire_conn = true;
        return false;
    }
    stream.stream_send_window += q_wu;
    return true;
}

inline fn wait_for_client_send_window(
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    dec_dt: http2::DynamicTable&,
    stream: ClientStream&,
) -> bool {
    let stall_dl = send_window_wait_deadline_ns(stream);
    loop {
        if is_deadline_ns_exceeded(stall_dl) {
            stream.status = StatusCode.DeadlineExceeded;
            return false;
        }
        guard apply_queued_client_stream_window(stream) else { return false; }
        if min(stream.stream_send_window, conn.h2_peer_conn_send_window) > 0 { return true; }
        let prev_rx_len = stream.rx_buf.len;
        let prev_cwin = conn.h2_peer_conn_send_window;
        let prev_swin = stream.stream_send_window;
        let ok_dr, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
        guard ok_dr else {
            mark_client_stream_recv_failed(conn, stream);
            return false;
        }
        guard apply_queued_client_stream_window(stream) else { return false; }
        if stream.recv_closed { return false; }
        if min(stream.stream_send_window, conn.h2_peer_conn_send_window) > 0 ||
            stream.rx_buf.len < prev_rx_len ||
            conn.h2_peer_conn_send_window != prev_cwin ||
            stream.stream_send_window != prev_swin {
            continue;
        }
        let step = read_client_h2_step(conn, enc_dt, dec_dt, stream, 5000);
        if step == ClientReadStepStatus.Error {
            mark_client_stream_recv_failed(conn, stream);
            return false;
        }
        if stream.recv_closed { return false; }
    }
}

inline fn send_client_stream_lpm_chunks(
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    dec_dt:  http2::DynamicTable&,
    stream:  ClientStream&,
    lpm_buf: const u8[:],
    end_str: bool,
) -> bool {
    var off:        i64         = 0;
    var wire_chunk: u8[..16400] = [];
    let max_f = max(1, min(stream.max_frame_size as i64, rfc::H2_DEFAULT_MAX_FRAME_SIZE));
    loop {
        guard off >= 0 && off < lpm_buf.len else { break; }
        if is_client_stream_deadline_exceeded(stream) {
            stream.status = StatusCode.DeadlineExceeded;
            if off > 0 { stream.retire_conn = true; stream.send_closed = true; stream.is_active = false; }
            return false;
        }
        guard wait_for_client_send_window(conn, enc_dt, dec_dt, stream) else {
            if off > 0 { stream.retire_conn = true; stream.send_closed = true; stream.is_active = false; }
            return false;
        }
        let avail = min(stream.stream_send_window, conn.h2_peer_conn_send_window);
        let chunk = min(lpm_buf.len - off, min(max_f, avail));
        let end_off = off + chunk;
        guard chunk > 0 && end_off >= off && end_off <= lpm_buf.len else {
            if off > 0 { stream.retire_conn = true; stream.send_closed = true; stream.is_active = false; }
            return false;
        }
        wire_chunk.clear();
        let is_last = end_str && (end_off >= lpm_buf.len);
        guard wire::encode_data_frame(stream.stream_id, lpm_buf[off..end_off], is_last, wire_chunk)
            && grpc_internal::send_transport_all(conn.transport, wire_chunk[..], stream.deadline_mono_ns) else {
            stream.retire_conn = true;
            stream.send_closed = true;
            stream.is_active = false;
            if is_client_stream_deadline_exceeded(stream) { stream.status = StatusCode.DeadlineExceeded; }
            return false;
        }
        stream.stream_send_window = if chunk < stream.stream_send_window {
            stream.stream_send_window - chunk
        } else {
            0
        };
        conn.h2_peer_conn_send_window = if chunk < conn.h2_peer_conn_send_window {
            conn.h2_peer_conn_send_window - chunk
        } else {
            0
        };
        off += chunk;
    }
    return true;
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
    guard send_client_stream_lpm_chunks(conn, enc_dt, dec_dt, stream, lpm_buf[..], end_stream) else {
        return false;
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
    if is_client_stream_deadline_exceeded(stream) {
        let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
        stream.status = StatusCode.DeadlineExceeded;
        return false;
    }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    var end_buf: u8[..16] = [];
    guard wire::encode_data_frame(stream.stream_id, "", true, end_buf) else { return false; }
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    guard grpc_internal::send_transport_all(
        session.pool.conns[c_idx].transport, end_buf[..], stream.deadline_mono_ns,
    ) else {
        stream.retire_conn = true;
        stream.send_closed = true;
        stream.is_active = false;
        if is_client_stream_deadline_exceeded(stream) {
            stream.status = StatusCode.DeadlineExceeded;
        }
        return false;
    }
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
    guard !stream.parser.has_error else { return false; }
    if read_stream_message(stream, out, out_compressed) {
        return true;
    }
    guard !stream.parser.has_error else { return false; }
    guard !stream.recv_closed && !stream.cancelled && stream.conn_id >= 0 && stream.hpack_idx >= 0 else {
        return false;
    }
    let c_idx: i64 = session.pool.find_connection_index(stream.conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let conn .= session.pool.conns[c_idx];
    let enc_dt .= http2::hpack_enc_slot(stream.hpack_idx);
    let dec_dt .= http2::hpack_dec_slot(stream.hpack_idx);

    let ok_buf, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
    if !ok_buf {
        mark_client_stream_recv_failed(conn, stream);
        return false;
    }
    if read_stream_message(stream, out, out_compressed) { return true; }
    guard !stream.parser.has_error && !stream.recv_closed else { return false; }

    loop {
        if is_client_stream_deadline_exceeded(stream) {
            let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
            stream.status = StatusCode.DeadlineExceeded;
            return false;
        }
        let step = read_client_h2_step(conn, enc_dt, dec_dt, stream, 5000);
        if step == ClientReadStepStatus.IdleTimeout { continue; }
        if step == ClientReadStepStatus.Error {
            if is_client_stream_deadline_exceeded(stream) {
                let _ = cancel_stream(session, stream, rfc::H2_ERR_CANCEL);
                stream.status = StatusCode.DeadlineExceeded;
            }
            mark_client_stream_recv_failed(conn, stream);
            return false;
        }
        if read_stream_message(stream, out, out_compressed) { return true; }
        guard !stream.parser.has_error && !stream.recv_closed else { return false; }
    }
}

fn handoff_sibling_rx_on_close(
    conn:   net::PooledConnection&,
    stream: ClientStream&,
) -> bool {
    guard stream.rx_buf.len > 0 else { return true; }
    if !stream.retire_conn && stream.hpack_idx >= 0 {
        let enc_dt .= http2::hpack_enc_slot(stream.hpack_idx);
        let dec_dt .= http2::hpack_dec_slot(stream.hpack_idx);
        let ok_dr, _ = drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, stream);
        if !ok_dr {
            stream.retire_conn = true;
            conn.no_new_exchanges = true;
            return false;
        }
    }
    guard stream.rx_buf.len > 0 else { return true; }
    let kept = if stream.hpack_idx >= 0 {
        client_internal::mux_raw_rx_append(stream.hpack_idx, stream.rx_buf[..])
    } else {
        conn.rx_buf.try_append(stream.rx_buf[..])
    };
    if kept { stream.rx_buf.clear(); }
    return kept;
}

fn pop_queued_stream_data_len(hpack_idx: i32, stream_id: u32) -> u32, bool {
    var total: u32 = 0;
    var hdr = http2::FrameHeader { .. };
    var pay: u8[..16384] = [];
    loop {
        let found, ok_pop = client_internal::mux_pop_next_frame_for_stream(
            hpack_idx, stream_id, hdr, pay,
        );
        guard ok_pop else { return 0, false; }
        if !found { break; }
        if hdr.frame_type == rfc::H2_FRAME_DATA {
            total += min(hdr.length, 0xFFFFFFFF - total);
        }
    }
    return total, true;
}

fn release_closing_stream_conn_window(
    conn:   net::PooledConnection&,
    stream: ClientStream&,
) -> bool {
    var conn_wu: u32 = stream.pending_conn_wu;
    stream.pending_conn_wu = 0;
    stream.pending_stream_wu = 0;
    if stream.hpack_idx >= 0 && stream.stream_id > 0 {
        let queued_wu, ok_q = pop_queued_stream_data_len(stream.hpack_idx, stream.stream_id);
        guard ok_q else { return false; }
        conn_wu = goose_core::add_sat_u32(conn_wu, queued_wu);
    }
    guard conn_wu > 0 else { return true; }
    var wu_buf: u8[..16] = [];
    guard wire::encode_window_update_frame(0, conn_wu, wu_buf) else { return false; }
    return grpc_internal::send_transport_all(conn.transport, wu_buf[..]);
}

// Idempotently closes a live HTTP/2 client stream and returns or closes its pooled connection.
fn close_client_stream(session: client::Session&, stream: ClientStream&) {
    guard stream.conn_id >= 0 else {
        stream.is_active = false;
        return;
    }
    let cid = stream.conn_id;
    let c_idx: i64 = session.pool.find_connection_index(cid);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else {
        reset_cli_mux_hpack_headers(stream.hpack_idx);
        session.pool.close_pooled_connection(cid);
        stream.conn_id = -1;
        stream.is_active = false;
        return;
    }
    let conn .= session.pool.conns[c_idx];
    if (!stream.recv_closed || !stream.send_closed) && !stream.rst_sent && stream.stream_id > 0 {
        if !stream.cancelled {
            var rst_buf: u8[..16] = [];
            if wire::encode_rst_stream_frame(stream.stream_id, rfc::H2_ERR_CANCEL, rst_buf) {
                let _ = grpc_internal::send_transport_all(conn.transport, rst_buf[..]);
            }
        }
        stream.retire_conn = true;
    }
    let has_siblings = conn.active_allocations > 1;
    if has_siblings { stream.recv_closed = true; }
    var handed_off = if has_siblings { handoff_sibling_rx_on_close(conn, stream) } else { stream.rx_buf.len == 0 };
    if has_siblings && handed_off {
        handed_off = release_closing_stream_conn_window(conn, stream);
    }
    reset_cli_mux_hpack_headers(stream.hpack_idx, stream.stream_id);
    if has_siblings && handed_off {
        // Defense(grpc-mux-sibling-iso): Mark retiring connections no_new_exchanges and release
        // this stream slot so active sibling streams keep their socket and queued mux headers.
        if stream.retire_conn { conn.no_new_exchanges = true; }
        let now_ns = core::as_nanos(core::monotonic_now()) as i64;
        session.pool.release_connection(cid, now_ns);
    } else if !stream.retire_conn && !conn.no_new_exchanges && handed_off {
        let now_ns = core::as_nanos(core::monotonic_now()) as i64;
        session.pool.release_connection(cid, now_ns);
    } else {
        reset_cli_mux_hpack_headers(stream.hpack_idx);
        session.pool.close_pooled_connection(cid);
    }
    stream.conn_id = -1;
    stream.is_active = false;
}
