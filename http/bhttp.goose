// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Binary HTTP messages (RFC 9292), known-length (0/1) and indeterminate-length (2/3) framing.
// Supports informational 1xx responses, trailers, and payloads up to 64 KiB.
// === Binary HTTP Codec (http/bhttp.goose, RFC 9292) ===
//
//   known-length (0/1) & indeterminate-length (2/3) framing
//     -> bhttp_encode_{request,response}{,_indeterminate}
//     -> bhttp_decode_{request,response} (+ 1xx info & trailers)
//
// Usage:
//   var wire: u8[..8192] = [];
//   let n = http::bhttp_encode_request(req, wire);
// ===
namespace wing_http;

import std;
import rfc.h3_quic;
import core;
import .headers;
import http.codec_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- RFC 9292 Framing Indicators (Section 3.3) -----------------------------

const BHTTP_FRAME_INDET_LEN_REQUEST:  u8  = 2;     // RFC 9292 Section 3.3
const BHTTP_FRAME_INDET_LEN_RESPONSE: u8  = 3;     // RFC 9292 Section 3.3
const BHTTP_MAX_INFO_RESPONSES:       i64 = 8;     // RFC 9292 Section 3.5.1
const BHTTP_MAX_BODY_BYTES:           i64 = 65536; // RFC 9292 Section 3.7

// Informational 1xx response section decoded ahead of the final BHTTP response (RFC 9292 §3.5.1).
struct BhttpInfoResponse {
    status:  i32       = 100,
    headers: HeaderMap = HeaderMap { .. },
}

// Binary-encoded HTTP request (RFC 9292 Section 3.1 / 3.2).
// `scheme`, `authority`, and `target` map to RFC 9292 Section 3.4 Request Control Data
// (Method, Scheme, Authority, Path). When `target` is a full URL, `bhttp_encode_request`
// decomposes it into `(scheme, authority, path)` automatically.
struct BhttpRequest {
    method:    u8[..16]    = "GET",
    scheme:    u8[..16]    = "https",
    authority: u8[..256]   = [],
    target:    u8[..2048]  = [],
    headers:   HeaderMap   = HeaderMap { .. },
    trailers:  HeaderMap   = HeaderMap { .. },
    body:      u8[..65536] = [],
    body_len:  i32         = 0,
}

// Binary-encoded HTTP response (RFC 9292 Section 3.1 / 3.2).
struct BhttpResponse {
    status:        i32                    = 200,
    informational: BhttpInfoResponse[..8] = [],
    headers:       HeaderMap              = HeaderMap { .. },
    trailers:      HeaderMap              = HeaderMap { .. },
    body:          u8[..65536]            = [],
    body_len:      i32                    = 0,
}

// ---- variable-length integer helpers (RFC 9000 Section 16 encoding) --------

// Consumes one length-prefixed byte string starting at idx (RFC 9292 Section 3.6).
// Advances idx past the value on success; idx is unchanged on failure.
//
// Example:
//   raw = [0x03, 'G', 'E', 'T'], idx = 0
//   returns: value = "GET", ok = true, idx = 4
fn bhttp_read_len_bytes(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    var scan = idx;
    let n, ok = rfc::decode_varint_cursor(raw, scan);
    let pos = scan;
    guard ok && pos >= 0 && pos <= raw.len else { return "", false; }
    guard n <= ((raw.len - pos) as u64) else { return "", false; }
    let end = pos + (n as i64);
    guard pos >= 0 && pos <= end && end <= raw.len else { return "", false; }
    let val = raw[pos..end];
    idx = end;
    return val, true;
}

// ---- field section and content (RFC 9292 Sections 3.6-3.7) -----------------

// Decodes a single binary HTTP trailer field line and advances `idx` (RFC 9292 §3.3).
//
// Example:
//   sec = [0x04, 'e', 't', 'a', 'g', 0x02, '3', '3'], idx = 0
//   returns: true, idx = 8 (consumed 8 bytes)
fn bhttp_decode_trailer_line(sec: const u8[:], idx: i64&) -> bool {
    var scan = idx;
    let name_len, ok1 = rfc::decode_varint_cursor(sec, scan);
    let name_start = scan;
    guard ok1 && name_start >= 0 && name_start <= sec.len else { return false; }
    guard name_len >= 1 && name_len <= ((sec.len - name_start) as u64) else { return false; }
    let name_end = name_start + (name_len as i64);
    guard name_start >= 0 && name_start <= name_end && name_end <= sec.len else { return false; }
    let name = sec[name_start..name_end];
    scan = name_end;

    let val_len, ok2 = rfc::decode_varint_cursor(sec, scan);
    let val_start = scan;
    guard ok2 && val_start >= 0 && val_start <= sec.len else { return false; }
    guard val_len <= ((sec.len - val_start) as u64) else { return false; }
    let val_end = val_start + (val_len as i64);
    guard val_start >= 0 && val_start <= val_end && val_end <= sec.len else { return false; }
    let val = sec[val_start..val_end];

    guard !rfc::is_disallowed_trailer_field(name) else { return false; }
    guard is_valid_header_name_h2(name) && is_valid_header_value(val) else {
        return false;
    }
    idx = val_end;
    return true;
}

// ---- request codec (RFC 9292 Sections 3.1, 3.3, 3.4) -----------------------

fn bhttp_encode_request_impl<B>(req: const BhttpRequest&, is_indet: bool, out: B&) -> i32 {
    guard req.method.len >= 1 && is_valid_token_swar(req.method[..]) else { return -1; }
    guard req.body_len >= 0 && req.body_len <= req.body.len else { return -1; }

    var scheme_buf: u8[..16]   = [];
    var auth_buf:   u8[..256]  = [];
    var path_buf:   u8[..2048] = [];
    guard http_internal::resolve_bhttp_request_control(req, scheme_buf, auth_buf, path_buf) else { return -1; }

    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let indicator = if is_indet { BHTTP_FRAME_INDET_LEN_REQUEST } else { rfc::BHTTP_FRAME_KNOWN_LEN_REQUEST };
    guard out.try_push(indicator) else { return -1; }
    guard http_internal::bhttp_put_len_bytes(out, req.method[..]) else { return -1; }
    guard http_internal::bhttp_put_len_bytes(out, scheme_buf[..]) else { return -1; }
    guard http_internal::bhttp_put_len_bytes(out, auth_buf[..]) else { return -1; }
    guard http_internal::bhttp_put_len_bytes(out, path_buf[..]) else { return -1; }
    let blen = req.body_len as i64;
    guard blen >= 0 && blen <= req.body.len else { return -1; }
    let ok_tail = if is_indet {
        http_internal::bhttp_encode_indet_tail(req.headers, req.body[..blen], req.trailers, out)
    } else {
        http_internal::bhttp_encode_tail(req.headers, req.body[..blen], req.trailers, out)
    };
    guard ok_tail else { return -1; }
    committed = true;
    return out.len as i32;
}

// RFC 9292 Section 3.4: Request Control Data - Encodes a known-length binary HTTP request (framing indicator 0).
//
// Example:
//   req = { method: "GET", scheme: "https", target: "/index.html", ... }, out = []
//   returns: n > 0 with out[0] == 0x00, or -1 on overflow/invalid control data
fn bhttp_encode_request<B>(req: const BhttpRequest&, out: B&) -> i32 {
    return bhttp_encode_request_impl(req, false, out);
}

// RFC 9292 Section 3.2: Encodes an indeterminate-length binary HTTP request (framing indicator 2).
//
// Example:
//   req = { method: "GET", scheme: "https", target: "/index.html", ... }, out = []
//   returns: n > 0 with out[0] == 0x02, or -1 on overflow/invalid control data
fn bhttp_encode_request_indeterminate<B>(req: const BhttpRequest&, out: B&) -> i32 {
    return bhttp_encode_request_impl(req, true, out);
}

// Decodes a known-length (0) or indeterminate-length (2) binary HTTP request (RFC 9292 Sections 3.1-3.4).
// Leaves `out` reset on failure.
//
// Example:
//   raw = [0x00, 0x03, 'G','E','T', 0x05, 'h','t','t','p','s', 0x0B, ...("example.com"), 0x01, '/', 0x00]
//   returns: ok = true, out.method = "GET", out.scheme = "https", out.authority = "example.com"
// Defense(bhttp-decode-strict): Enforces lowercase field names via is_valid_header_name_h2,
// decodes leading 1xx sections on known-length responses, and resets out on request error.
fn bhttp_decode_request(raw: const u8[:], out: BhttpRequest&) -> bool {
    http_internal::reset_bhttp_request(out);

    var idx: i64 = 0;
    let frame, ok0 = rfc::decode_varint_cursor(raw, idx);
    let is_indet = frame == BHTTP_FRAME_INDET_LEN_REQUEST;
    guard ok0 && (frame == rfc::BHTTP_FRAME_KNOWN_LEN_REQUEST || is_indet) else { return false; }

    let method, ok1 = bhttp_read_len_bytes(raw, idx);
    guard ok1 && method.len >= 1 && method.len <= 16 && is_valid_token_swar(method) else {
        return false;
    }

    let scheme, ok2 = bhttp_read_len_bytes(raw, idx);
    let authority, ok3 = bhttp_read_len_bytes(raw, idx);
    let path, ok4 = bhttp_read_len_bytes(raw, idx);
    guard ok2 && ok3 && ok4 && http_internal::validate_bhttp_decoded_control(method, scheme, authority, path) else {
        return false;
    }
    out.method.append(method);
    out.scheme.append(scheme);
    out.authority.append(authority);
    out.target.append(path);

    let ok_tail = if is_indet {
        http_internal::bhttp_decode_indet_tail(raw, idx, out.headers, out.body, out.body_len, out.trailers)
    } else {
        http_internal::bhttp_decode_tail(raw, idx, out.headers, out.body, out.body_len, out.trailers)
    };
    if !ok_tail {
        http_internal::reset_bhttp_request(out);
        return false;
    }
    // RFC 9292 Section 3.4 & RFC 9113 Section 8.3.1: Control-data authority and Host header MUST match.
    if out.headers.has_header("host") {
        let host_hdr = out.headers.get_header("host");
        if out.authority.len == 0 || !out.authority[..].eq_ascii_fold(host_hdr) {
            http_internal::reset_bhttp_request(out);
            return false;
        }
    }
    return true;
}

// ---- response codec (RFC 9292 Sections 3.1, 3.3, 3.5) ----------------------

fn bhttp_encode_response_impl<B>(res: const BhttpResponse&, is_indet: bool, out: B&) -> i32 {
    guard res.status >= 200 && res.status <= 599 else { return -1; }
    guard res.body_len >= 0 && res.body_len <= res.body.len else { return -1; }

    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let indicator = if is_indet { BHTTP_FRAME_INDET_LEN_RESPONSE } else { rfc::BHTTP_FRAME_KNOWN_LEN_RESPONSE };
    guard out.try_push(indicator) else { return -1; }
    for &info_res in res.informational {
        guard info_res.status >= 100 && info_res.status <= 199 && info_res.status != 101 else { return -1; }
        guard http_internal::bhttp_append_varint(info_res.status as u64, out) else { return -1; }
        let ok_info = if is_indet {
            http_internal::bhttp_encode_indet_field_section(info_res.headers, false, out)
        } else {
            http_internal::bhttp_encode_known_field_section(info_res.headers, false, out)
        };
        guard ok_info else { return -1; }
    }
    guard http_internal::bhttp_append_varint(res.status as u64, out) else { return -1; }
    let blen = res.body_len as i64;
    guard blen >= 0 && blen <= res.body.len else { return -1; }
    let ok_tail = if is_indet {
        http_internal::bhttp_encode_indet_tail(res.headers, res.body[..blen], res.trailers, out)
    } else {
        http_internal::bhttp_encode_tail(res.headers, res.body[..blen], res.trailers, out)
    };
    guard ok_tail else { return -1; }
    committed = true;
    return out.len as i32;
}

// Encodes a known-length binary HTTP response (framing indicator 1), including 1xx informational sections and trailers.
//
// Example:
//   res = { status: 200, ... }, out = []
//   returns: n > 0 with out[0] == 0x01, or -1 on overflow/invalid status
fn bhttp_encode_response<B>(res: const BhttpResponse&, out: B&) -> i32 {
    return bhttp_encode_response_impl(res, false, out);
}

// RFC 9292 Section 3.2: Encodes an indeterminate-length binary HTTP response (framing indicator 3).
//
// Example:
//   res = { status: 200, ... }, out = []
//   returns: n > 0 with out[0] == 0x03, or -1 on overflow/invalid status
fn bhttp_encode_response_indeterminate<B>(res: const BhttpResponse&, out: B&) -> i32 {
    return bhttp_encode_response_impl(res, true, out);
}

// Consumes any leading 1xx informational status sections into `out.informational` and returns the final status code.
//
// Example:
//   raw = [0x01, 0x40, 0xC8], idx = 1
//   returns: status = 200, ok = true
fn decode_bhttp_info_sections(raw: const u8[:], idx: i64&, is_indet: bool, out: BhttpResponse&) -> i64, bool {
    var status: i64 = 0;
    loop {
        let st, ok1 = rfc::decode_varint_cursor(raw, idx);
        guard ok1 && st >= 100 && st <= 599 && st != 101 else {
            http_internal::reset_bhttp_response(out);
            return 0, false;
        }
        status = st as i64;
        guard status < 200 else { break; }
        guard out.informational.len < BHTTP_MAX_INFO_RESPONSES else {
            http_internal::reset_bhttp_response(out);
            return 0, false;
        }
        var info_item = BhttpInfoResponse { status: status as i32, .. };
        let ok_info = if is_indet {
            http_internal::bhttp_decode_indet_field_section(raw, idx, info_item.headers)
        } else {
            http_internal::bhttp_decode_known_info_section(raw, idx, info_item.headers)
        };
        guard ok_info && out.informational.try_push(info_item) else {
            http_internal::reset_bhttp_response(out);
            return 0, false;
        }
    }
    return status, true;
}

// Decodes a known-length (1) or indeterminate-length (3) binary HTTP response (RFC 9292 Sections 3.1-3.5).
// Preserves 1xx informational responses and trailers.
//
// Example:
//   raw = [0x01, 0x40, 0xC8], out = BhttpResponse { .. }
//   returns: ok = true, out.status = 200 (truncated sections decode as empty)
fn bhttp_decode_response(raw: const u8[:], out: BhttpResponse&) -> bool {
    http_internal::reset_bhttp_response(out);

    var idx: i64 = 0;
    let frame, ok0 = rfc::decode_varint_cursor(raw, idx);
    let is_indet = frame == BHTTP_FRAME_INDET_LEN_RESPONSE;
    guard ok0 && (frame == rfc::BHTTP_FRAME_KNOWN_LEN_RESPONSE || is_indet) else { return false; }

    let status, ok_info = decode_bhttp_info_sections(raw, idx, is_indet, out);
    guard ok_info else { return false; }
    out.status = status as i32;

    let ok_tail = if is_indet {
        http_internal::bhttp_decode_indet_tail(raw, idx, out.headers, out.body, out.body_len, out.trailers)
    } else {
        http_internal::bhttp_decode_tail(raw, idx, out.headers, out.body, out.body_len, out.trailers)
    };
    if !ok_tail {
        http_internal::reset_bhttp_response(out);
        return false;
    }
    if (out.status == 204 || out.status == 304) && (out.body.len > 0 || out.body_len > 0) {
        out.status = 200;
        out.headers.reset_for_keep_alive();
        out.body.clear();
        out.body_len = 0;
        return false;
    }
    return true;
}
