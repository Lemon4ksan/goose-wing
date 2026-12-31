// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC Framing, Status, Health & Client Internal Helpers ===
//
// Module map:
//   MIME/meta  -> matches_media_type / is_web[_text] / is_valid_custom_metadata
//   codec/pb   -> {compress,decompress}_grpc_payload / read_pb_{tag,len_bytes} / write_pb_*
//   unary/web  -> parse_status_proto_field / parse_web_{trailer_line,unary_body} / decode_native_*
//
// Usage:
//   let tag_num, wire_ty, ok = grpc_internal::read_pb_tag(wire, idx);
//   let ok_meta = grpc_internal::is_valid_custom_metadata("x-trace-id", "abc");

// Internal helpers for gRPC framing, status codecs, health checks, and client parsing.
namespace wing_grpc_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.grpc;
import http.headers;
import http.request;
import http.response;
import .constants;
import .framing;
import .status;
import .health;
import .client;

namespace core = wing_core;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Media Type & Framing Internal Helpers ------------------------------

inline fn matches_media_type(ct: const u8[:], prefix: const u8[:]) -> bool {
    let rem, ok_p = ct.strip_prefix_fold(prefix);
    guard ok_p else { return false; }
    var rest = rem;
    if rest.len > 0 && rest[0] == '+' {
        rest = rest[1..];
        var sub_len: i64 = 0;
        for b in rest {
            if !goose_core::is_tchar(b) { break; }
            sub_len += 1;
        }
        guard sub_len > 0 && sub_len <= rest.len else { return false; }
        rest = rest[sub_len..];
    }
    rest = rest.trim_lws_start();
    return rest.len == 0 || (rest[0] == ';' && !rest.contains_byte(','));
}

inline fn is_web(ct: const u8[:]) -> bool {
    let trimmed = ct.trim_lws();
    return matches_media_type(trimmed, rfc::GRPC_WEB_CONTENT_TYPE)
        || matches_media_type(trimmed, rfc::GRPC_WEB_TEXT_CONTENT_TYPE);
}

inline fn is_web_text(ct: const u8[:]) -> bool {
    let trimmed = ct.trim_lws();
    return matches_media_type(trimmed, rfc::GRPC_WEB_TEXT_CONTENT_TYPE);
}

inline fn merge_varint_septet(acc: u64, b: u8, shift: u64) -> u64 {
    return acc | (((b & 0x7F) as u64) << (shift & 63));
}

inline fn is_metadata_key_char(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || goose_core::is_ascii_digit(b) || b == '-' || b == '_' || b == '.';
}

// Validates one gRPC service or method path segment.
// Allows ASCII 0x21..0x7E except '/', '?', '#', '\\' and '%'; max 128 bytes.
// Rejects '.' and '..' so WHATWG URL normalization cannot traverse base paths.
// Defense(grpc-path-traversal): Backslash and percent can alter URL path splitting or encode dot segments.
inline fn is_valid_path_segment(seg: const u8[:]) -> bool {
    guard seg.len > 0 && seg.len <= 128 else { return false; }
    var has_non_dot = false;
    var has_bad = false;
    for b in seg {
        has_bad = has_bad
            || !(b > 0x20 && b < 0x7F && b != '/' && b != '?' && b != '#' && b != '\\' && b != '%');
        has_non_dot = has_non_dot || b != '.';
    }
    guard !has_bad && (has_non_dot || seg.len > 2) else { return false; }
    return true;
}

// Defense(grpc-meta-crlf): Rejects reserved keys, non-[a-z0-9._-] key bytes, and CR/LF/CTL/NUL
// values so custom metadata cannot inject gRPC-Web trailers or spoof grpc-status.
fn is_valid_custom_metadata(key: const u8[:], val: const u8[:]) -> bool {
    guard key.len > 0 && key[0] != ':' else { return false; }
    guard !key.eq_ascii_fold(rfc::HEADER_GRPC_STATUS) else { return false; }
    guard !key.eq_ascii_fold(rfc::HEADER_GRPC_MESSAGE) else { return false; }
    guard !key.eq_ascii_fold(rfc::HEADER_GRPC_STATUS_DETAILS_BIN) else { return false; }
    guard !key.eq_ascii_fold("content-type") else { return false; }
    guard !key.eq_ascii_fold("te") else { return false; }
    for b in key {
        guard is_metadata_key_char(b) else { return false; }
    }
    for v in val {
        guard v == '\t' || (v >= 0x20 && v <= 0x7E) || v >= 0x80 else { return false; }
    }
    return true;
}

fn append_call_content_type_headers(
    cfg:         const grpc::CallConfig&,
    out_headers: http::HeaderMap&,
) -> bool {
    if cfg.is_web_text {
        return out_headers.append_header("content-type", rfc::GRPC_WEB_TEXT_PROTO)
            && out_headers.append_header("accept", rfc::GRPC_WEB_TEXT_PROTO);
    }
    if cfg.is_web {
        return out_headers.append_header("content-type", rfc::GRPC_WEB_CONTENT_TYPE_PROTO);
    }
    return out_headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
}

fn append_call_metadata_headers(
    cfg:         const grpc::CallConfig&,
    out_headers: http::HeaderMap&,
) -> bool {
    for &m in cfg.metadata {
        if is_valid_custom_metadata(m.key[..], m.value[..]) {
            guard out_headers.append_header(m.key[..], m.value[..]) else { return false; }
        }
    }
    return true;
}

// Validates the call config and builds a unary HTTP request, filling out_resp on failure.
fn prepare_unary_call_request(
    cfg:         const grpc::CallConfig&,
    base_url:    const u8[:],
    request_msg: const u8[:],
    out_resp:    grpc::Response&,
    out_req:     http::Request&,
) -> bool {
    let cfg_st = grpc::validate_call_config(cfg);
    if cfg_st != grpc::StatusCode.Ok {
        out_resp.status = cfg_st;
        let msg = if cfg_st == grpc::StatusCode.Unimplemented {
            "Unsupported gRPC compression encoding"
        } else {
            "Invalid gRPC service or method"
        };
        let _ = out_resp.message.try_set(msg);
        return false;
    }
    if !cfg.try_build_http_request(base_url, request_msg, out_req) {
        out_resp.status = grpc::StatusCode.Unimplemented;
        let _ = out_resp.message.try_set("Failed to encode gRPC request payload");
        return false;
    }
    return true;
}

// Applies resolved request compression to a stream, disabling unsupported encodings.
fn apply_client_stream_compression(
    stream:   grpc::ClientStream&,
    use_comp: bool,
    comp_enc: const u8[:],
) {
    let enc, is_comp = grpc::resolve_client_compression(use_comp, comp_enc);
    stream.use_compression = is_comp;
    if is_comp {
        guard is_compressed_grpc_encoding(enc)
            && stream.compression_encoding.try_set(enc) else {
            stream.status = grpc::StatusCode.Unimplemented;
            stream.is_active = false;
        }
    }
}

// Parses a gRPC-Web `grpc-status` trailer value into `out_status` and flags.
//
// Example:
//   val = "0", saw_status_key = false
//   returns: true, out_status = grpc::StatusCode.Ok, found_valid_status = true
inline fn parse_web_trailer_status_val(
    val:                const u8[:],
    saw_status_key:     bool&,
    found_valid_status: bool&,
    out_status:         grpc::StatusCode&,
) -> bool {
    if saw_status_key {
        out_status = grpc::StatusCode.Unknown;
        return false;
    }
    saw_status_key = true;
    if val.len == 0 {
        return true;
    }
    let status_int, ok_code = val.parse_u32_dec();
    if !ok_code {
        out_status = grpc::StatusCode.Unknown;
        return false;
    }
    out_status = grpc::status_from_code(status_int);
    found_valid_status = true;
    return true;
}

// Parses a gRPC-Web trailer header line ("name: value") into status, message, details b64, or custom trailers.
//
// Example:
//   line = "grpc-status: 0"
//   returns: true, out_status = grpc::StatusCode.Ok, found_valid_status = true
fn parse_web_trailer_line<B, D>(
    line:               const u8[:],
    saw_status_key:     bool&,
    found_valid_status: bool&,
    out_status:         grpc::StatusCode&,
    out_message:        B&,
    out_details_b64:    D&,
    out_trailers:       http::HeaderMap&,
) -> bool {
    let name, raw_val, ok_split = line.split_once_byte(':');
    guard ok_split && name.len > 0 else { return false; }
    for b in name {
        guard goose_core::is_tchar(b) else { return false; }
    }
    for vb in raw_val {
        guard vb == '\t' || (vb >= 0x20 && vb <= 0x7E) || vb >= 0x80 else { return false; }
    }
    let val = raw_val.trim_lws();
    if name.eq_ascii_fold("grpc-status") {
        return parse_web_trailer_status_val(val, saw_status_key, found_valid_status, out_status);
    }
    if name.eq_ascii_fold("grpc-message") {
        out_message.clear();
        grpc::decode_message(val, out_message);
        return true;
    }
    if name.eq_ascii_fold(rfc::HEADER_GRPC_STATUS_DETAILS_BIN) {
        return out_details_b64.try_set(val);
    }
    guard http::is_valid_header_name(name) && http::is_valid_header_value(val) else {
        return false;
    }
    let _ = out_trailers.append_header(name, val);
    return true;
}

// ---- Status & Protowire Internal Helpers --------------------------------

inline fn is_message_unencoded(b: u8) -> bool {
    return b >= 0x20 && b <= 0x7E && b != '%';
}

fn convert_timeout_unit(num: u64, unit: u8) -> u64, bool {
    if unit == 'H' { return goose_core::mul_sat_u64(num, 3600000), true; }
    if unit == 'M' { return goose_core::mul_sat_u64(num, 60000), true; }
    if unit == 'S' { return goose_core::mul_sat_u64(num, 1000), true; }
    if unit == 'm' { return num, true; }
    if unit == 'u' {
        let q, _ = goose_core::div_rem_u64(num, 1000);
        return if num > 0 && num < 1000 { 1 } else { q }, true;
    }
    if unit == 'n' {
        let q, _ = goose_core::div_rem_u64(num, 1000000);
        return if num > 0 && num < 1000000 { 1 } else { q }, true;
    }
    return 0, false;
}

// Defense(grpc-pseudo-status): Reads :status when headers.status_code is 0 or 200 and rejects
// negative codes before u16 cast.
inline fn resolve_effective_http_status(headers: const http::HeaderMap&) -> i32 {
    if headers.status_code < 0 {
        return 500;
    }
    if headers.status_code != 0 && headers.status_code != 200 {
        return headers.status_code as u16;
    }
    let pseudo_st = headers.get_header(":status").trim_lws();
    if pseudo_st.len > 0 {
        let code_u32, ok_st = pseudo_st.parse_u32_dec();
        if ok_st && code_u32 >= 100 && code_u32 <= 599 {
            return code_u32 as i32;
        }
        return 500;
    }
    return if headers.status_code == 0 { 0 } else { 200 };
}

abortfree fn protowire_varint_len(val: u64) -> u64 {
    return ((70 - clz(val | 1)) / 7) as u64;
}

inline fn write_protowire_varint(val: u64, dst: u8[:], pos: u64&) {
    var p = pos as i64;
    let n = dst.len;
    guard p >= 0 && p < n else { return; }
    var v = val;
    while v >= 0x80 && p < n {
        dst[p] = ((v & 0x7F) as u8) | 0x80;
        p += 1;
        v = v >> 7;
    }
    if p < n {
        dst[p] = (v & 0x7F) as u8;
        p += 1;
    }
    pos = p as u64;
}

inline fn write_pb_varint_buf<B>(val: u64, out: B&) -> bool {
    let req_len = protowire_varint_len(val) as i64;
    let needed = goose_core::add_sat_i64(out.len, req_len);
    guard needed <= out.cap else { return false; }
    var v = val;
    while v >= 0x80 {
        guard out.try_push(((v & 0x7F) as u8) | 0x80) else { return false; }
        v = v >> 7;
    }
    return out.try_push((v & 0x7F) as u8);
}

fn write_pb_varint_field_buf<B>(field_num: u32, val: u64, out: B&) -> bool {
    guard field_num >= 1 && field_num <= grpc::PB_MAX_FIELD_NUM else { return false; }
    let tag = goose_core::shl_sat_u64(field_num, 3) | (grpc::PB_WIRE_VARINT as u64);
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard write_pb_varint_buf(tag, out) && write_pb_varint_buf(val, out) else { return false; }
    committed = true;
    return true;
}

fn write_pb_bytes_field_buf<B>(field_num: u32, payload: const u8[:], out: B&) -> bool {
    guard field_num >= 1 && field_num <= grpc::PB_MAX_FIELD_NUM else { return false; }
    let tag = goose_core::shl_sat_u64(field_num, 3) | (grpc::PB_WIRE_LEN as u64);
    let len_u64 = payload.len as u64;
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard write_pb_varint_buf(tag, out)
        && write_pb_varint_buf(len_u64, out)
        && out.try_append(payload) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn clamp_utf8_prefix_len(s: const u8[:], max_bytes: i64) -> i64 {
    if s.len <= max_bytes { return s.len; }
    var cut = max(max_bytes, 0);
    while cut > 0 && (s[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    return cut;
}

// Decodes padded or unpadded standard/URL-safe Base64 `trimmed` into bounded buffer `out`.
//
// Example:
//   trimmed = "CAMSA2JhZA", out = []
//   returns: true, out = "\x08\x03\x12\x03bad"
inline fn decode_base64_into<B>(trimmed: const u8[:], out: B&) -> bool {
    if (trimmed.len & 3) == 0 {
        return core::base64_decode(trimmed, out) || core::base64url_decode(trimmed, out);
    }
    guard (trimmed.len & 3) != 1 && !trimmed.contains_byte('=') else { return false; }
    var padded: u8[..6000] = [];
    guard padded.try_set(trimmed) else { return false; }
    while (padded.len & 3) != 0 {
        guard padded.try_push('=') else { return false; }
    }
    return core::base64_decode(padded[..], out) || core::base64url_decode(trimmed, out);
}

// Reads a Protobuf field tag at `idx`, returning `(field_num, wire_type, ok)`.
//
// Example:
//   wire = [0x0A, 0x01, 'a'], idx = 0
//   returns: 1, 2, true, idx = 1
fn read_pb_tag(wire: const u8[:], idx: i64&) -> u32, u32, bool {
    let tag, ok_tag = grpc::pb_read_varint(wire, idx);
    let raw_fnum = tag >> 3;
    guard ok_tag && raw_fnum >= 1 && raw_fnum <= grpc::PB_MAX_FIELD_NUM else { return 0, 0, false; }
    return raw_fnum as u32, (tag & 0x07) as u32, true;
}

// Reads a length-delimited Protobuf field payload (`len` varint + `len` bytes) from `wire` at `idx`.
//
// Example:
//   wire = "\x04type", idx = 0
//   returns: "type", true, idx = 5
fn read_pb_len_bytes(wire: const u8[:], idx: i64&) -> const u8[:], bool {
    let len_u64, ok_len = grpc::pb_read_varint(wire, idx);
    guard ok_len && len_u64 <= 0x7FFFFFFFFFFFFFFF else {
        return "", false;
    }
    let start_pos = idx;
    let len_i64 = len_u64 as i64;
    guard start_pos >= 0 && start_pos <= wire.len && len_i64 >= 0 && len_i64 <= wire.len - start_pos else {
        return "", false;
    }
    let end_pos = start_pos + len_i64;
    guard start_pos >= 0 && start_pos <= end_pos && end_pos <= wire.len else {
        return "", false;
    }
    let slice = wire[start_pos..end_pos];
    idx = end_pos;
    return slice, true;
}

// Decodes a single `google.protobuf.Any` submessage (`field 1 = type_url`, `field 2 = value`).
//
// Example:
//   wire = [0x0A, 0x04, 't', 'y', 'p', 'e', 0x12, 0x02, 0x01, 0x02]
//   returns: true, out_detail.type_url = "type", out_detail.value = [0x01, 0x02]
fn decode_any_detail(wire: const u8[:], out_detail: grpc::ErrorDetail&) -> bool {
    var tmp_type: u8[..128] = [];
    var tmp_val:  u8[..256] = [];
    var pos:      i64       = 0;
    let total = wire.len;
    var has_field = false;
    while pos < total {
        let fnum, wtype, ok_tag = read_pb_tag(wire, pos);
        guard ok_tag else { return false; }
        if fnum == 1 || fnum == 2 {
            guard wtype == grpc::PB_WIRE_LEN else { return false; }
            let slice, ok_len = read_pb_len_bytes(wire, pos);
            guard ok_len else { return false; }
            if fnum == 1 {
                guard slice.validate_utf8() && tmp_type.try_set(slice) else { return false; }
            } else {
                guard tmp_val.try_set(slice) else { return false; }
            }
            has_field = true;
        } else {
            guard grpc::pb_skip_field(wire, pos, wtype) else { return false; }
        }
    }
    guard has_field else { return false; }
    let _ = out_detail.type_url.try_set(tmp_type[..]);
    let _ = out_detail.value.try_set(tmp_val[..]);
    return true;
}

// Parses a single wire field from a `google.rpc.Status` protobuf payload.
//
// Example:
//   wire = [0x08, 0x03], idx = 0
//   returns: true, idx = 2, out_code = 3
// Defense(grpc-web-framing): Rejects duplicate/reordered trailer frames, rolls back out on LPM
// overflow, and rejects >u32 status varints.
fn parse_status_proto_field<B>(
    wire:        const u8[:],
    idx:         i64&,
    out_code:    u32&,
    out_msg:     B&,
    out_details: grpc::ErrorDetail[..4]&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    let fnum, wtype, ok_tag = read_pb_tag(wire, idx);
    guard ok_tag else { return false; }
    if fnum == 1 {
        guard wtype == grpc::PB_WIRE_VARINT else { return false; }
        let v, ok_v = grpc::pb_read_varint(wire, idx);
        guard ok_v && v <= 16 else { return false; }
        out_code = v as u32;
        committed = true;
        return true;
    }
    if fnum != 2 && fnum != 3 {
        guard grpc::pb_skip_field(wire, idx, wtype) else { return false; }
        committed = true;
        return true;
    }
    guard wtype == grpc::PB_WIRE_LEN else { return false; }
    let slice, ok_len = read_pb_len_bytes(wire, idx);
    guard ok_len else { return false; }
    if fnum == 2 {
        guard slice.validate_utf8() else { return false; }
        let take_len = min(max(clamp_utf8_prefix_len(slice, out_msg.cap), 0), slice.len);
        let _ = out_msg.try_set(slice[..take_len]);
    } else {
        var detail = grpc::ErrorDetail { .. };
        guard decode_any_detail(slice, detail) else { return false; }
        let _ = out_details.try_push(detail);
    }
    committed = true;
    return true;
}

// ---- Health Check Internal Helpers --------------------------------------

// Decodes and validates a protobuf `HealthCheckRequest` payload (field 1 = `service` UTF-8 string).
//
// Example:
//   req_payload = "\x0A\x0Amy.Service"
//   returns: "my.Service", true
fn try_decode_health_check_request(req_payload: const u8[:]) -> const u8[:], bool {
    var pos: i64 = 0;
    let total = req_payload.len;
    var svc = req_payload[..0];
    while pos < total {
        let fnum, wtype, ok_tag = read_pb_tag(req_payload, pos);
        guard ok_tag else { return "", false; }
        if fnum == 1 {
            guard wtype == grpc::PB_WIRE_LEN else { return "", false; }
            let slice, ok_len = read_pb_len_bytes(req_payload, pos);
            guard ok_len && slice.validate_utf8() else { return "", false; }
            svc = slice;
        } else {
            guard grpc::pb_skip_field(req_payload, pos, wtype) else { return "", false; }
        }
    }
    return svc, true;
}

// ---- Compression & Client Internal Helpers ------------------------------

inline fn is_compressed_grpc_encoding(enc: const u8[:]) -> bool {
    let trimmed = enc.trim_lws();
    return trimmed.eq_ascii_fold("gzip")
        || trimmed.eq_ascii_fold("deflate")
        || trimmed.eq_ascii_fold("zstd");
}

fn compress_grpc_payload<B>(src: const u8[:], encoding: const u8[:], out: B&) -> bool {
    let enc = encoding.trim_lws();
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var ok = false;
    if enc.len == 0 || enc.eq_ascii_fold("gzip") {
        ok = core::gzip_compress(src, out, 6);
    } else if enc.eq_ascii_fold("deflate") {
        ok = core::zlib_compress(src, out, 6);
    } else if enc.eq_ascii_fold("zstd") {
        ok = core::zstd_compress(src, out);
    }
    guard ok else { return false; }
    committed = true;
    return true;
}

inline fn classify_compress_error(err: core::CompressError) -> grpc::StatusCode {
    if err == core::CompressError.OutputBufferOverflow {
        return grpc::StatusCode.ResourceExhausted;
    }
    return grpc::StatusCode.Internal;
}

// Atomically appends `hdr` and `payload` to `out`, rolling back `out.len` if either write fails.
inline fn append_pb_header_and_payload<B>(hdr: const u8[:], payload: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    if !out.try_append(hdr) || !out.try_append(payload) {
        out.resize(saved_len);
        return false;
    }
    return true;
}

fn decompress_grpc_payload<B>(
    src:       const u8[:],
    encoding:  const u8[:],
    max_bytes: i64,
    out:       B&,
) -> bool, grpc::StatusCode {
    let enc = encoding.trim_lws();
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var ok = false;
    var err = core::CompressError.None;
    if enc.eq_ascii_fold("gzip") {
        ok, err = core::gzip_decompress_with_limit(src, out, max_bytes);
    } else if enc.eq_ascii_fold("deflate") {
        ok, err = core::zlib_decompress_with_limit(src, out, max_bytes);
    } else if enc.eq_ascii_fold("zstd") {
        ok, err = core::zstd_decompress_with_limit(src, out, max_bytes);
    } else {
        return false, grpc::StatusCode.Unimplemented;
    }
    guard ok else { return false, classify_compress_error(err); }
    committed = true;
    return true, grpc::StatusCode.Ok;
}

inline fn append_custom_metadata_to_request(req: http::Request&, meta: const grpc::Metadata[:]) {
    for &m in meta {
        if is_valid_custom_metadata(m.key[..], m.value[..]) {
            req.set_header(m.key[..], m.value[..]);
        }
    }
}

inline fn append_web_data_frame(
    frame_payload: const u8[:],
    is_comp:       bool,
    enc_hdr:       const u8[:],
    out_resp:      grpc::Response&,
) -> bool {
    out_resp.is_compressed = is_comp;
    if !is_comp {
        let next_len = goose_core::add_sat_i64(out_resp.payload.len, frame_payload.len);
        guard next_len <= rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE else {
            out_resp.status = grpc::StatusCode.ResourceExhausted;
            return false;
        }
        out_resp.payload.append(frame_payload);
        return true;
    }
    let ok_dec, dec_st = decompress_grpc_payload(
        frame_payload, enc_hdr, rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE, out_resp.payload,
    );
    if !ok_dec {
        out_resp.status = dec_st;
    }
    return ok_dec;
}

inline fn fail_web_decode(out_resp: grpc::Response&) -> bool {
    out_resp.payload.clear();
    if out_resp.status == grpc::StatusCode.Ok {
        out_resp.status = grpc::StatusCode.Internal;
    }
    return false;
}

// Decodes an uncompressed or compressed gRPC-Web trailer frame payload.
//
// Example:
//   frame_payload = "grpc-status: 0\r\n", is_comp = false
//   returns: true, out_resp.status = grpc::StatusCode.Ok
inline fn decode_web_trailer_frame(
    frame_payload: const u8[:],
    is_comp:       bool,
    enc_hdr:       const u8[:],
    out_resp:      grpc::Response&,
) -> bool {
    if !is_comp {
        if !grpc::parse_web_trailers_full(
            frame_payload, out_resp.status, out_resp.message, out_resp.trailers, out_resp.details,
        ) {
            out_resp.status = grpc::StatusCode.Unknown;
            out_resp.payload.clear();
            return false;
        }
        return true;
    }
    var tr_decomp: u8[>..] = [];
    let ok_dec, _ = decompress_grpc_payload(
        frame_payload, enc_hdr, rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE, tr_decomp,
    );
    guard ok_dec else { return fail_web_decode(out_resp); }
    if !grpc::parse_web_trailers_full(
        tr_decomp[..], out_resp.status, out_resp.message, out_resp.trailers, out_resp.details,
    ) {
        out_resp.status = grpc::StatusCode.Unknown;
        out_resp.payload.clear();
        return false;
    }
    return true;
}

// Scans gRPC-Web data and trailer frames in `wire_bytes` for a unary RPC response.
//
// Example:
//   wire_bytes = "\x00\x00\x00\x00\x05hello\x80\x00\x00\x00\x0Fgrpc-status: 0\r\n"
//   returns: true, found_data = true, found_trailer = true
fn scan_web_unary_frames(
    wire_bytes:    const u8[:],
    out_resp:      grpc::Response&,
    found_data:    bool&,
    found_trailer: bool&,
    enc_hdr:       const u8[:] = "",
) -> bool {
    guard wire_bytes.len <= 0xFFFFFFFF else { return fail_web_decode(out_resp); }
    let wire_len = wire_bytes.len as u32;
    var offset:        u32     = 0;
    var frame_payload: u8[>..] = [];
    while offset < wire_len {
        guard !found_trailer else { return fail_web_decode(out_resp); }
        frame_payload.clear();
        var is_trailers = false;
        var is_comp = false;
        let consumed, ok_frame = grpc::decode_web_frame(
            wire_bytes[..], offset, frame_payload, is_trailers, is_comp,
        );
        guard ok_frame else { return fail_web_decode(out_resp); }
        let comp_st = grpc::validate_recv_compression(is_comp, enc_hdr, false);
        guard comp_st == grpc::StatusCode.Ok else {
            out_resp.status = comp_st;
            out_resp.payload.clear();
            return false;
        }

        if is_trailers {
            guard decode_web_trailer_frame(frame_payload[..], is_comp, enc_hdr, out_resp) else {
                return fail_web_decode(out_resp);
            }
            found_trailer = true;
        } else {
            guard !found_data && append_web_data_frame(frame_payload[..], is_comp, enc_hdr, out_resp) else {
                return fail_web_decode(out_resp);
            }
            found_data = true;
        }
        guard consumed > 0 && consumed <= wire_len - offset else { return fail_web_decode(out_resp); }
        offset += consumed;
    }
    return true;
}

inline fn finalize_web_trailers_only_resp(
    res_headers:  const http::HeaderMap&,
    res_trailers: const http::HeaderMap&,
    found_data:   bool,
    out_resp:     grpc::Response&,
) -> bool {
    let has_hdr_status = grpc::extract_status(res_headers, res_trailers, out_resp.status, out_resp.message);
    guard !found_data && has_hdr_status else {
        return fail_web_decode(out_resp);
    }
    let tr_det = res_trailers.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    let hdr_det = res_headers.get_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    let details_b64 = if tr_det.len > 0 { tr_det } else { hdr_det };
    if details_b64.len > 0 {
        let _ = grpc::decode_status_details(
            details_b64, out_resp.status, out_resp.status, out_resp.message, out_resp.details,
        );
    }
    http::append_all_headers(res_trailers, out_resp.trailers);
    out_resp.is_trailers_only = true;
    if out_resp.status == grpc::StatusCode.Ok { return fail_web_decode(out_resp); }
    return true;
}

// Parses a gRPC-Web response body into payload, trailers, and rich status details.
//
// Example:
//   body = "\x00\x00\x00\x00\x05hello\x80\x00\x00\x00\x0Fgrpc-status: 0\r\n"
//   returns: true, out_resp.payload = "hello", out_resp.status = Ok
fn parse_web_unary_body(
    res_headers:  const http::HeaderMap&,
    res_trailers: const http::HeaderMap&,
    body:         const u8[:],
    out_resp:     grpc::Response&,
) -> bool {
    var wire_bytes: u8[>..] = [];
    let content_type = res_headers.get_header("content-type");
    if content_type.len > 0 && !is_web(content_type) {
        out_resp.status = grpc::status_from_http(resolve_effective_http_status(res_headers));
        return false;
    }
    if is_web_text(content_type) {
        guard grpc::decode_web_text(body, wire_bytes) else { return fail_web_decode(out_resp); }
    } else {
        wire_bytes.append(body);
    }

    var found_trailer = false;
    var found_data = false;
    let enc_hdr = res_headers.get_header(rfc::HEADER_GRPC_ENCODING);
    guard scan_web_unary_frames(wire_bytes[..], out_resp, found_data, found_trailer, enc_hdr) else {
        return fail_web_decode(out_resp);
    }
    if !found_trailer {
        return finalize_web_trailers_only_resp(res_headers, res_trailers, found_data, out_resp);
    }
    let http_st = resolve_effective_http_status(res_headers);
    if http_st != 200 && out_resp.status == grpc::StatusCode.Ok {
        out_resp.status = grpc::status_from_http(http_st);
    }
    if !found_data {
        out_resp.is_trailers_only = true;
        if out_resp.status == grpc::StatusCode.Ok { return fail_web_decode(out_resp); }
    }
    return true;
}

inline fn count_header_occurrences(m: const http::HeaderMap&, name: const u8[:]) -> i64 {
    var count: i64 = 0;
    for &e in m.entries {
        if http::entry_name(m, e).eq_ascii_fold(name) {
            count += 1;
        }
    }
    return count;
}

// Extracts `grpc-status`, `grpc-message`, `grpc-status-details-bin`, and custom trailers from `res`.
//
// Example:
//   res.trailers["grpc-status"] = "0", res.status_code = 200
//   returns: true, out_resp.status = grpc::StatusCode.Ok
inline fn extract_client_response_status(res: const http::Response&, out_resp: grpc::Response&) -> bool {
    out_resp.trailers.clear();
    http::append_all_headers(res.trailers, out_resp.trailers);
    let tr_cnt = count_header_occurrences(res.trailers, rfc::HEADER_GRPC_STATUS);
    let hd_cnt = count_header_occurrences(res.headers, rfc::HEADER_GRPC_STATUS);
    if tr_cnt > 1 || (tr_cnt == 0 && hd_cnt > 1) {
        out_resp.status = grpc::StatusCode.Unknown;
        return false;
    }
    let in_trailers = tr_cnt == 1;
    let in_headers = !in_trailers && hd_cnt == 1;
    if !in_trailers && !in_headers {
        out_resp.status = grpc::status_from_http(res.status_code);
        return false;
    }
    let status_val = if in_trailers {
        res.trailer(rfc::HEADER_GRPC_STATUS)
    } else {
        res.header(rfc::HEADER_GRPC_STATUS)
    };
    let msg_val = if in_trailers {
        res.trailer(rfc::HEADER_GRPC_MESSAGE)
    } else {
        res.header(rfc::HEADER_GRPC_MESSAGE)
    };
    out_resp.status = grpc::status_from_code(grpc::parse_status_code(status_val));
    if res.status_code != 200 && out_resp.status == grpc::StatusCode.Ok {
        out_resp.status = grpc::status_from_http(res.status_code);
    }
    if msg_val.len > 0 {
        grpc::decode_message(msg_val, out_resp.message);
    }
    var details_b64 = res.trailer(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    if details_b64.len == 0 {
        details_b64 = res.header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN);
    }
    if details_b64.len > 0 {
        let _ = grpc::decode_status_details(
            details_b64, out_resp.status, out_resp.status, out_resp.message, out_resp.details,
        );
    }
    return true;
}

// Decodes and validates a native HTTP/2 or HTTP/3 unary gRPC response LPM body.
//
// Example:
//   body = "\x00\x00\x00\x00\x05hello", has_wire_status = true
//   returns: true, out_resp.payload = "hello"
fn decode_native_unary_body(
    body:            const u8[:],
    enc_hdr:         const u8[:],
    has_wire_status: bool,
    out_resp:        grpc::Response&,
) -> bool {
    if body.len >= 5 {
        guard has_wire_status else {
            out_resp.payload.clear();
            return false;
        }
        var comp = false;
        let consumed, ok_lpm = grpc::decode_lpm(body, 0, out_resp.payload, comp);
        guard ok_lpm && consumed == body.len else { return fail_web_decode(out_resp); }
        out_resp.is_compressed = comp;
        let comp_st = grpc::validate_recv_compression(comp, enc_hdr, false);
        if comp_st != grpc::StatusCode.Ok {
            out_resp.status = comp_st;
            out_resp.payload.clear();
            return false;
        }
        if comp {
            var decomp_buf: u8[>..] = [];
            let ok_dec, dec_st = decompress_grpc_payload(
                out_resp.payload[..], enc_hdr, rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE, decomp_buf,
            );
            guard ok_dec else {
                out_resp.status = dec_st;
                out_resp.payload.clear();
                return false;
            }
            out_resp.payload.clear();
            out_resp.payload.append(decomp_buf[..]);
        } else {
            guard out_resp.payload.len <= rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE else {
                out_resp.status = grpc::StatusCode.ResourceExhausted;
                out_resp.payload.clear();
                return false;
            }
        }
        return true;
    }

    if body.len == 0 && has_wire_status {
        out_resp.is_trailers_only = true;
        if out_resp.status == grpc::StatusCode.Ok { return fail_web_decode(out_resp); }
        return true;
    }

    return fail_web_decode(out_resp);
}
