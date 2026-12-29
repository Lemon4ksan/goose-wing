// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC Status, Message, Timeout & Details Codecs (RFC 3986) ===
//
// Module map:
//   status  -> ok / error / extract_status
//   headers -> {encode,decode}_message / {encode,parse}_timeout
//   details -> build_status_details / encode_status_details_bin / decode_status_details
//
// Usage:
//   let st = grpc::error(grpc::StatusCode.InvalidArgument, "bad input");
//   let ms, ok = grpc::parse_timeout("500m");

// gRPC status code management, percent-encoded grpc-message, and grpc-timeout codecs.
// Conforms to gRPC Over HTTP/2 Specification and RFC 3986.
namespace wing_grpc;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.grpc;
import http.headers;
import .constants;
import .internal;

namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Value-Returned Status Constructors ---------------------------------

fn ok() -> Status {
    return Status {
        code:    StatusCode.Ok,
        message: [],
    };
}

fn error(code: StatusCode, message: const u8[:]) -> Status {
    var status = Status {
        code:    code,
        message: [],
    };
    let take_len = min(message.len, status.message.cap);
    guard take_len >= 0 && take_len <= message.len else { return status; }
    let _ = status.message.try_set(message[..take_len]);
    return status;
}

// ---- Percent Codec for grpc-message -------------------------------------

// Percent-encodes message string for `grpc-message` header.
// Characters in 0x20..0x7E except '%' remain unescaped; all others are %XX encoded.
// Defense(grpc-message-encode-cap): Reserves 3 bytes per %XX escape against max_out_len and uses
// try_push/try_append so encoding cannot overflow or split escapes.
fn encode_message<B>(raw: const u8[:], out: B&, max_out_len: i64 = -1) {
    for b in raw {
        if grpc_internal::is_message_unencoded(b) {
            if max_out_len >= 0 && out.len >= max_out_len { break; }
            guard out.try_push(b) else { break; }
            continue;
        }
        if max_out_len >= 0 && max_out_len - out.len < 3 { break; }
        var esc: u8[..4] = ['%'];
        goose_core::format_u8_hex(b, esc, true);
        guard out.try_append(esc[..]) else { break; }
    }
}

// Percent-decodes `grpc-message` header value into raw message bytes.
// Clamps decoded output to 256 bytes and target buffer capacity to prevent overflow.
//
// Example:
//   encoded = "unknown%20error"
//   returns: out = "unknown error"
// Defense(grpc-message-cap): Stops decoding at 256 bytes and uses try_push so oversized
// grpc-message headers cannot abort bounded output buffers.
fn decode_message<B>(encoded: const u8[:], out: B&) {
    out.clear();
    var rem = encoded;
    while rem.len > 0 {
        guard out.len < 256 else { break; }
        let b = rem[0];
        if b == '%' && rem.len >= 3 {
            let h = goose_core::hex_digit_to_val(rem[1]);
            let l = goose_core::hex_digit_to_val(rem[2]);
            if h >= 0 && l >= 0 {
                guard out.try_push((((h as u8) << 4) | (l as u8))) else { break; }
                rem = rem[3..];
                continue;
            }
        }
        guard out.try_push(b) else { break; }
        rem = rem[1..];
    }
}

// ---- grpc-timeout Codec (Units: H, M, S, m, u, n) -----------------------

// Formats millisecond duration into standard gRPC timeout string (max 8 digits per gRPC spec).
// Invariant(grpc-timeout-bounds): Coarsens non-round timeouts above 99999999 ms to S/M/H so
// encoded values never exceed 8 digits; compute_safe_deadline maps 0 ms to non-zero expired.
fn encode_timeout<B>(timeout_ms: u64, out: B&) {
    if timeout_ms == 0 {
        let _ = out.try_append("0m");
        return;
    }
    let max_val: u64 = 99999999;
    let qh, rh = goose_core::div_rem_u64(timeout_ms, 3600000);
    let qm, rm = goose_core::div_rem_u64(timeout_ms, 60000);
    let qs, rs = goose_core::div_rem_u64(timeout_ms, 1000);
    let cs, _ = goose_core::div_rem_u64(goose_core::add_sat_u64(timeout_ms, 999), 1000);
    let cm, _ = goose_core::div_rem_u64(goose_core::add_sat_u64(timeout_ms, 59999), 60000);
    let ch, _ = goose_core::div_rem_u64(goose_core::add_sat_u64(timeout_ms, 3599999), 3600000);
    var val = 0 as u64;
    var unit: u8 = 'H';
    if rh == 0 && qh <= max_val {
        val = qh;
    } else if rm == 0 && qm <= max_val {
        val = qm;
        unit = 'M';
    } else if rs == 0 && qs <= max_val {
        val = qs;
        unit = 'S';
    } else if timeout_ms <= max_val {
        val = timeout_ms;
        unit = 'm';
    } else if cs <= max_val {
        val = cs;
        unit = 'S';
    } else if cm <= max_val {
        val = cm;
        unit = 'M';
    } else {
        val = min(ch, max_val);
    }
    var tmp: u8[..16] = [];
    val.format_u64_dec(tmp);
    tmp.push(unit);
    let _ = out.try_append(tmp[..]);
}

// Parses standard gRPC timeout string into milliseconds.
// Supports H (Hours), M (Minutes), S (Seconds), m (Millis), u (Micros), n (Nanos).
//
// Example:
//   val = "100m"
//   returns: 100, true
fn parse_timeout(val: const u8[:]) -> u64, bool {
    let trimmed = val.trim_lws();
    guard trimmed.len >= 2 else { return 0, false; }

    let last_idx = (goose_core::sub_sat_u64(trimmed.len as u64, 1)) as i64;
    let unit = trimmed[last_idx];
    let num_slice = trimmed[..^1];

    guard num_slice.len <= 8 else { return 0, false; } // gRPC spec max 8 digits
    let num, ok_num = num_slice.parse_u64_dec();
    guard ok_num else { return 0, false; }

    return grpc_internal::convert_timeout_unit(num, unit);
}

// ---- Status Extraction from Headers & Trailers --------------------------

// Extracts gRPC status and message from trailers (or headers in Trailers-Only responses).
// Returns true if a wire grpc-status header was explicitly found.
// If absent, falls back to mapping the HTTP status code and returns false.
//
// Example:
//   headers = { ":status": "200" }, trailers = { "grpc-status": "0" }
//   returns: true, out_status = StatusCode.Ok
fn extract_status<B>(
    headers:     const http::HeaderMap&,
    trailers:    const http::HeaderMap&,
    out_status:  StatusCode&,
    out_message: B&,
) -> bool {
    out_message.clear();
    let http_code = grpc_internal::resolve_effective_http_status(headers);

    let tr_cnt = grpc_internal::count_header_occurrences(trailers, rfc::HEADER_GRPC_STATUS);
    let hd_cnt = grpc_internal::count_header_occurrences(headers, rfc::HEADER_GRPC_STATUS);
    if tr_cnt > 1 || (tr_cnt == 0 && hd_cnt > 1) {
        out_status = StatusCode.Unknown;
        return false;
    }
    let trailer_status = trailers.get_header(rfc::HEADER_GRPC_STATUS);
    if tr_cnt == 1 || trailer_status.len > 0 {
        let code_int, ok_code = trailer_status.trim_lws().parse_u32_dec();
        out_status = if ok_code { status_from_code(code_int) } else { StatusCode.Unknown };
        if http_code != 200 && out_status == StatusCode.Ok {
            out_status = status_from_http(http_code);
        }

        let trailer_msg = trailers.get_header(rfc::HEADER_GRPC_MESSAGE);
        if trailer_msg.len > 0 {
            decode_message(trailer_msg, out_message);
        }
        return true;
    }

    let header_status = headers.get_header(rfc::HEADER_GRPC_STATUS);
    if hd_cnt == 1 || header_status.len > 0 {
        let code_int, ok_code = header_status.trim_lws().parse_u32_dec();
        out_status = if ok_code { status_from_code(code_int) } else { StatusCode.Unknown };
        if http_code != 200 && out_status == StatusCode.Ok {
            out_status = status_from_http(http_code);
        }

        let header_msg = headers.get_header(rfc::HEADER_GRPC_MESSAGE);
        if header_msg.len > 0 {
            decode_message(header_msg, out_message);
        }
        return true;
    }

    out_status = status_from_http(http_code);
    return false;
}

// ---- Protowire Status Serialization (grpc-status-details-bin) ------------

// Serializes `google.rpc.Status` (`field 1 = code (varint, tag 0x08)`,
// `field 2 = message (length-delimited, tag 0x12)`) directly into `dst` without
// heap allocation or external `protoc` codegen.
// Enforces Invariant 13: returns `(0, false)` when `dst` capacity is insufficient.
//
// Example:
//   code = 3, msg = "bad", dst = [0; 16]
//   returns: (7, true), dst[0..7] = [0x08, 0x03, 0x12, 0x03, 'b', 'a', 'd']
// Defense(grpc-status-neg-code): Rejects negative i32 status codes before casting to u64 to
// prevent debug range-check aborts.
fn build_status_details(code: i32, msg: const u8[:], dst: u8[:]) -> i32, bool {
    guard code >= 0 else { return 0, false; }
    let code_u64 = code as u64;
    let code_len = if code != 0 {
        goose_core::add_sat_u64(1, grpc_internal::protowire_varint_len(code_u64))
    } else {
        2
    };
    let msg_len_u64 = msg.len as u64;
    let msg_total = if msg.len > 0 {
        goose_core::add_sat_u64(
            goose_core::add_sat_u64(1, grpc_internal::protowire_varint_len(msg_len_u64)),
            msg_len_u64,
        )
    } else {
        0
    };
    let required = goose_core::add_sat_u64(code_len, msg_total);

    guard (dst.len as u64) >= required && dst.len >= 1 else { return 0, false; }

    var pos = 0 as u64;
    dst[0] = rfc::PROTO_TAG_STATUS_CODE;
    pos = 1;
    grpc_internal::write_protowire_varint(code_u64, dst, pos);

    if msg.len > 0 {
        let p0 = pos as i64;
        guard p0 >= 0 && p0 < dst.len else { return 0, false; }
        dst[p0] = rfc::PROTO_TAG_STATUS_MESSAGE;
        pos = (p0 + 1) as u64;
        grpc_internal::write_protowire_varint(msg_len_u64, dst, pos);
        let p1 = pos as i64;
        guard p1 >= 0 && p1 <= dst.len - msg.len else { return 0, false; }
        let p2 = p1 + msg.len;
        guard p2 >= p1 && p2 <= dst.len else { return 0, false; }
        dst[p1..p2].copy_from(msg);
        pos = p2 as u64;
    }

    return pos as i32, true;
}

// Encodes `Status` as Base64 `google.rpc.Status` (`code`, `message`, and `details` Any items)
// for the `grpc-status-details-bin` header/trailer. Rolls back `out_b64` on capacity overflow.
fn encode_status_details_bin<B>(st: const Status&, out_b64: B&) -> bool {
    let saved_len = out_b64.len;
    var committed = false;
    defer if !committed { out_b64.resize(saved_len); };

    var raw_pb: u8[..4096] = [];
    let code_u64 = status_to_code(st.code) as u64;
    guard grpc_internal::write_pb_varint_field_buf(1, code_u64, raw_pb) else { return false; }
    if st.message.len > 0 {
        guard grpc_internal::write_pb_bytes_field_buf(2, st.message[..], raw_pb) else { return false; }
    }
    var any_pb: u8[..512] = [];
    for &d in st.details {
        any_pb.clear();
        if d.type_url.len > 0 {
            guard grpc_internal::write_pb_bytes_field_buf(1, d.type_url[..], any_pb) else { return false; }
        }
        if d.value.len > 0 {
            guard grpc_internal::write_pb_bytes_field_buf(2, d.value[..], any_pb) else { return false; }
        }
        guard grpc_internal::write_pb_bytes_field_buf(3, any_pb[..], raw_pb) else { return false; }
    }

    var b64_tmp: u8[..6000] = [];
    core::base64_encode(raw_pb[..], b64_tmp);
    guard out_b64.try_append(b64_tmp[..]) else { return false; }
    committed = true;
    return true;
}

// Decodes Base64-encoded `grpc-status-details-bin` (`google.rpc.Status`) trailer.
// Enforces the `grpc-go` security invariant: if `google.rpc.Status.code` disagrees with
// `expected_code` (`grpc-status` trailer), `out_status` is overridden to `StatusCode.Internal`.
//
// Example:
//   b64_val = "CAMSA2JhZA==", expected_code = StatusCode.InvalidArgument
//   returns: true, out_status = InvalidArgument, out_msg = "bad"
fn decode_status_details<B>(
    b64_val:       const u8[:],
    expected_code: StatusCode,
    out_status:    StatusCode&,
    out_msg:       B&,
    out_details:   ErrorDetail[..4]&,
) -> bool {
    let trimmed = b64_val.trim_lws();
    guard trimmed.len > 0 else { return false; }
    var raw_pb: u8[..4096] = [];
    guard grpc_internal::decode_base64_into(trimmed, raw_pb) else { return false; }

    var proto_code:  u32              = 0;
    var tmp_msg:     u8[..256]        = [];
    var tmp_details: ErrorDetail[..4] = [];
    let wire = raw_pb[..];
    let wire_len = wire.len;
    var idx: i64 = 0;
    while idx < wire_len {
        guard grpc_internal::parse_status_proto_field(wire, idx, proto_code, tmp_msg, tmp_details) else {
            return false;
        }
    }

    if proto_code != status_to_code(expected_code) {
        guard out_msg.try_set("grpc: status code mismatch in grpc-status-details-bin") else {
            return false;
        }
        out_status = StatusCode.Internal;
        out_details.clear();
        return true;
    }
    if tmp_msg.len > 0 {
        guard out_msg.try_set(tmp_msg[..]) else { return false; }
    }
    out_status = expected_code;
    out_details.clear();
    for &d in tmp_details {
        out_details.push(d);
    }
    return true;
}
