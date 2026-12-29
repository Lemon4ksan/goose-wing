// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Connect-RPC Query & EndStream Envelope Codec ===
//
// Module map:
//   GET query -> is_connect_content_type / parse_connect_get_query
//   framing   -> {encode,decode}_connect_stream_frame
//   EndStream -> encode_connect_end_stream[_with_status] / parse_connect_end_stream
//
// Usage:
//   var params = grpc::ConnectUnaryGetParams { .. };
//   let st = grpc::parse_connect_get_query(query, params, out_payload);

// Connect Protocol (connectrpc.com) status mapping, unary HTTP GET query codec,
// and streaming EndStream (`0x02`) JSON envelope framer.
namespace wing_grpc;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import json;
import core;
import rfc.grpc;
import http.headers;
import .constants;
import .framing;
import .internal;
import .connect_internal;

namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Connect Protocol Unary GET Query & EndStream Envelope Codec --------

struct ConnectUnaryGetParams {
    encoding:    u8[..16] = [],
    compression: u8[..16] = [],
    base64:      bool     = false,
    has_version: bool     = false,
}

// Parses a Connect Protocol unary HTTP GET query string (`connect=v1&encoding=proto&base64=1&message=...`).
//
// Example:
//   query = "connect=v1&encoding=proto&base64=1&message=cGluZw"
//   returns: StatusCode.Ok, out_params.encoding = "proto", out_payload = "ping"
fn parse_connect_get_query(
    query:       const u8[:],
    out_params:  ConnectUnaryGetParams&,
    out_payload: u8[>..]&,
) -> StatusCode {
    var tmp_params = ConnectUnaryGetParams { .. };
    var msg_start: i64 = 0;
    var msg_end:   i64 = 0;
    let rem = if query.len > 0 && query[0] == '?' { query[1..] } else { query };
    let scan_st = grpc_internal::scan_connect_query_pairs(rem, tmp_params, msg_start, msg_end);
    guard scan_st == StatusCode.Ok else { return scan_st; }
    guard msg_start >= 0 && msg_start <= msg_end && msg_end <= rem.len else {
        return StatusCode.Unknown;
    }
    var decoded_payload: u8[>..] = [];
    let pay_st = grpc_internal::decode_connect_get_payload(rem[msg_start..msg_end], tmp_params, decoded_payload);
    if pay_st == StatusCode.Ok {
        out_params = tmp_params;
        out_payload.clear();
        out_payload.append(decoded_payload[..]);
    }
    return pay_st;
}

// Returns true if Content-Type is a Connect Protocol unary or streaming media type.
fn is_connect_content_type(ct: const u8[:]) -> bool {
    return grpc_internal::is_connect_unary_media_type(ct)
        || grpc_internal::is_connect_streaming_media_type(ct);
}

// Encodes a Connect streaming message frame (`0x00` uncompressed, `0x01` compressed with `encoding`).
fn encode_connect_stream_frame<B>(
    payload:    const u8[:],
    out:        B&,
    compressed: bool        = false,
    encoding:   const u8[:] = "gzip",
) -> bool {
    return try_encode_lpm(payload, out, compressed, encoding);
}

// Decodes a Connect streaming envelope frame (`0x00` data, `0x01` compressed data, `0x02` EndStream).
//
// Example:
//   wire = [0x02, 0x00, 0x00, 0x00, 0x02, '{', '}'], offset = 0
//   returns: total_len = 7, ok = true, out_end_stream = true, out_compressed = false
fn decode_connect_stream_frame<B>(
    wire:           const u8[:],
    offset:         u32,
    out:            B&,
    out_end_stream: bool&,
    out_compressed: bool&,
) -> u32, bool {
    let off = offset as i64;
    guard off <= wire.len else { return 0, false; }
    let rem = wire[off..];
    guard rem.len >= 5 else { return 0, false; }

    let flag = rem[0];
    guard (flag & ~(rfc::GRPC_FLAG_COMPRESSED | rfc::CONNECT_FLAG_END_STREAM)) == 0 else {
        return 0, false;
    }

    let len_val = goose_core::read_be_u32(rem, 1);
    let body = rem[5..];
    guard len_val <= 0xFFFFFFFA && body.len >= (len_val as i64) else { return 0, false; }
    guard out.try_set(body[..(len_val as i64)]) else { return 0, false; }
    out_end_stream = (flag & rfc::CONNECT_FLAG_END_STREAM) != 0;
    out_compressed = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;
    return goose_core::add_sat_u64(5, len_val) as u32, true;
}

// Shared Connect EndStream (`flag = 0x02`) JSON envelope encoder.
fn encode_connect_end_stream_impl<B>(
    code:     StatusCode,
    message:  const u8[:],
    details:  const ErrorDetail[:],
    trailers: const http::HeaderMap&,
    out:      B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var json_buf: u8[..8192] = [];
    guard json_buf.try_push('{') else { return false; }
    let has_err = code != StatusCode.Ok;
    if has_err {
        guard grpc_internal::append_connect_end_stream_error(
            code, message, json_buf, details,
        ) else {
            return false;
        }
    }
    if trailers.entries.len > 0 {
        if has_err {
            guard json_buf.try_push(',') else { return false; }
        }
        guard grpc_internal::append_connect_end_stream_metadata(trailers, json_buf) else { return false; }
    }
    guard json_buf.try_push('}') else { return false; }
    var hdr: u8[..8] = [];
    hdr.push(rfc::CONNECT_FLAG_END_STREAM);
    hdr.append_u32_be(json_buf.len as u32);
    guard out.try_append(hdr[..]) && out.try_append(json_buf[..]) else { return false; }
    committed = true;
    return true;
}

// Encodes a Connect Protocol streaming `EndStream` envelope frame (`flag = 0x02`) containing
// JSON error, optional `details`, and trailer metadata.
fn encode_connect_end_stream_with_status<B>(
    st:       const Status&,
    trailers: const http::HeaderMap&,
    out:      B&,
) -> bool {
    return encode_connect_end_stream_impl(st.code, st.message[..], st.details[..], trailers, out);
}

// Encodes a Connect Protocol streaming `EndStream` envelope frame (`flag = 0x02`) containing
// JSON error and trailer metadata (`{"error":{"code":"...","message":"..."},"metadata":{...}}`).
fn encode_connect_end_stream<B>(
    code:     StatusCode,
    message:  const u8[:],
    trailers: const http::HeaderMap&,
    out:      B&,
) -> bool {
    let empty_details: ErrorDetail[0] = [];
    return encode_connect_end_stream_impl(code, message, empty_details[..], trailers, out);
}

// Parses a Connect Protocol streaming `EndStream` JSON payload (`flag = 0x02`) into status,
// message, and trailer headers.
//
// Example:
//   json_bytes = "{\"error\":{\"code\":\"unauthenticated\",\"message\":\"bad token\"}}"
//   returns: true, out_status = StatusCode.Unauthenticated, out_message = "bad token"
// Defense(connect-endstream-cursor): Advances past metadata without jumping to EOF so trailing
// error objects cannot collapse to OK.
fn parse_connect_end_stream<B>(
    json_bytes:   const u8[:],
    out_status:   StatusCode&,
    out_message:  B&,
    out_trailers: http::HeaderMap&,
) -> bool {
    guard json_bytes.validate_utf8() else { return false; }
    var reader = json::reader(json_bytes);
    guard json::peek(reader) == '{' else { return false; }

    var tmp_status = StatusCode.Ok;
    var tmp_msg: u8[..256] = [];
    var tmp_trailers = http::HeaderMap { .. };
    var seen_error = false;
    var seen_meta = false;
    var had_error = false;
    var top_key: u8[..64] = [];

    json::each_member(reader) { raw_key =>
        if !grpc_internal::decode_connect_member_key(raw_key, top_key) {
            had_error = true;
            json::skip(reader);
        } else if top_key[..] == "error" {
            grpc_internal::parse_connect_error_member(reader, seen_error, tmp_status, tmp_msg, had_error);
        } else if top_key[..] == "metadata" {
            grpc_internal::parse_connect_metadata_member(reader, seen_meta, tmp_trailers, had_error);
        } else {
            json::skip(reader);
        }
    };

    guard json::finish(reader) && !had_error else { return false; }
    guard out_message.try_set(tmp_msg[..]) else { return false; }
    out_status = tmp_status;
    out_trailers = tmp_trailers;
    return true;
}
