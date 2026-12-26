// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC LPM Framing, gRPC-Web & Protobuf Primitives ===
//
// Module map:
//   LPM frames -> {try_,}encode_lpm / decode_lpm[_slice] / StreamParser (new/reset/feed/next)
//   gRPC-Web   -> encode_web_trailers* / decode_web_frame / parse_web_trailers* / *_web_text
//   Protobuf   -> pb_{read,write}_varint[_field] / pb_{read,write}_bytes_field / pb_skip_field
//
// Usage:
//   let ok = grpc::try_encode_lpm(payload, out);
//   let msg, comp, consumed, valid = grpc::decode_lpm_slice(out[..], 0);

// gRPC Length-Prefixed Message (LPM) binary framer, gRPC-Web codec, and Protobuf primitives.
// Conforms to gRPC HTTP/2 Wire Protocol Specification and gRPC-Web Protocol.
namespace wing_grpc;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.grpc;
import http.headers;
import .constants;
import .status;
import .internal;

namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Length-Prefixed Message (LPM) Framing ------------------------------

// Encodes a payload into a 5-byte Length-Prefixed Message (LPM):
// [1-byte Flag] [4-byte Big-Endian Length] [Payload]
// When `compressed` is true, `payload` is compressed using `encoding` (`gzip`, `deflate`, or `zstd`).
// Rolls back `out` and returns `false` on overflow, unsupported encoding, or compression error.
// Invariant(grpc-lpm-transactional): Validates LPM/frame bounds and out.try_set before mutating
// flags or cursors, and includes the 5-byte LPM header in StreamParser::feed limits.
fn try_encode_lpm<B>(
    payload:    const u8[:],
    out:        B&,
    compressed: bool        = false,
    encoding:   const u8[:] = "gzip",
) -> bool {
    guard (payload.len as u64) <= 0xFFFFFFFF else { return false; }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };

    if compressed {
        let enc = encoding.trim_lws();
        guard !enc.eq_ascii_fold("identity") else { return false; }
        var comp_buf: u8[>..] = [];
        guard grpc_internal::compress_grpc_payload(payload, enc, comp_buf)
            && (comp_buf.len as u64) <= 0xFFFFFFFF else {
            return false;
        }
        var hdr_c: u8[..8] = [];
        hdr_c.push(rfc::GRPC_FLAG_COMPRESSED);
        hdr_c.append_u32_be(comp_buf.len as u32);
        guard out.try_append(hdr_c[..]) && out.try_append(comp_buf[..]) else {
            return false;
        }
        committed = true;
        return true;
    }

    var hdr_u: u8[..8] = [];
    hdr_u.push(0x00);
    hdr_u.append_u32_be(payload.len as u32);
    guard out.try_append(hdr_u[..]) && out.try_append(payload) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a payload into a 5-byte Length-Prefixed Message (LPM) with Gzip when `compressed` is true.
fn encode_lpm<B>(payload: const u8[:], out: B&, compressed: bool = false) {
    let _ = try_encode_lpm(payload, out, compressed, "gzip");
}

// Decodes a single LPM frame starting at offset in wire bytes without buffer copying.
// Returns (payload_slice, is_compressed, bytes_consumed, ok).
//
// Example:
//   wire = [0x00, 0x00, 0x00, 0x00, 0x05, "hello"], offset = 0
//   returns: payload = "hello", is_comp = false, consumed = 10, ok = true
// Defense(grpc-web-strict): Rejects truncated 5-byte LPM prefixes, bad base64 padding, and
// missing/empty grpc-status without failing open to Ok.
fn decode_lpm_slice(wire: const u8[:], offset: u32) -> const u8[:], bool, u32, bool {
    let off = offset as i64;
    guard off <= wire.len else { return "", false, 0, false; }
    let rem = wire[off..];
    guard rem.len >= rfc::GRPC_LPM_HEADER_LEN else { return "", false, 0, false; }

    let flag = rem[0];
    guard (flag & ~rfc::GRPC_FLAG_COMPRESSED) == 0 else { return "", false, 0, false; }
    let is_compressed = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;

    let len_val = goose_core::read_be_u32(rem, 1);
    let body = rem[rfc::GRPC_LPM_HEADER_LEN..];
    guard len_val <= 0xFFFFFFFA && len_val <= body.len else {
        return "", false, 0, false;
    }
    let total_consumed = goose_core::add_sat_u64(rfc::GRPC_LPM_HEADER_LEN, len_val) as u32;
    return body[..(len_val as i64)], is_compressed, total_consumed, true;
}

// Decodes a single LPM frame starting at offset in wire bytes.
// Target buffer is replaced only after wire format and capacity validation succeed.
//
// Example:
//   wire = [0x00, 0x00, 0x00, 0x00, 0x05, "hello"], offset = 0
//   returns: consumed = 10, ok = true, out = "hello", out_compressed = false
fn decode_lpm<B>(wire: const u8[:], offset: u32, out: B&, out_compressed: bool&) -> u32, bool {
    let payload_slice, is_comp, consumed, ok = decode_lpm_slice(wire, offset);
    guard ok && out.try_set(payload_slice) else { return 0, false; }
    out_compressed = is_comp;
    return consumed, true;
}

// ---- Incremental Streaming LPM Parser -----------------------------------

// Reassembles LPM messages arriving across fragmented HTTP/2 or HTTP/3 DATA chunks.
struct StreamParser {
    max_size:  u32     = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE,
    read_pos:  i64     = 0,
    has_error: bool    = false,
    buf:       u8[>..] = [],
}

fn new_stream_parser(max_msg_size: u32 = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE) -> StreamParser {
    let eff_max = if max_msg_size > 0 { max_msg_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    return StreamParser {
        max_size:  eff_max,
        read_pos:  0,
        has_error: false,
        buf:       [],
    };
}

fn reset(p: StreamParser&) {
    p.read_pos = 0;
    p.has_error = false;
    p.buf.clear();
}

fn feed(p: StreamParser&, chunk: const u8[:]) -> bool {
    guard !p.has_error else { return false; }
    let unread_len = goose_core::sub_sat_i64(p.buf.len, p.read_pos) as u64;
    let cur_total = goose_core::add_sat_u64(unread_len, chunk.len as u64);
    let max_wire = goose_core::add_sat_u64(p.max_size, rfc::GRPC_LPM_HEADER_LEN);
    let max_buf_wire = max(goose_core::mul_sat_u64(max_wire, 4), 65536);
    guard cur_total <= max_buf_wire else {
        p.has_error = true;
        return false;
    }
    if p.read_pos > 0 {
        if p.read_pos >= p.buf.len {
            p.buf.clear();
            p.read_pos = 0;
        } else if goose_core::add_sat_u64(p.buf.len as u64, chunk.len as u64) > max_wire {
            p.buf.compact_wire_buffer(p.read_pos);
            p.read_pos = 0;
        }
    }
    p.buf.append(chunk);
    return true;
}

// Extracts the next available message. Returns true if a full message was consumed.
fn next_message<B>(p: StreamParser&, out: B&, out_compressed: bool&) -> bool {
    guard !p.has_error else { return false; }
    let rpos = p.read_pos;
    let buf = p.buf[..];
    guard rpos >= 0 && rpos <= buf.len else { return false; }
    let tail = buf[rpos..];
    guard tail.len >= (rfc::GRPC_LPM_HEADER_LEN as i64) else { return false; }

    let flag = tail[0];
    guard (flag & ~rfc::GRPC_FLAG_COMPRESSED) == 0 else {
        p.has_error = true;
        return false;
    }

    let len_val = goose_core::read_be_u32(tail, 1);
    let eff_max = if p.max_size > 0 { p.max_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    guard len_val <= eff_max else {
        p.has_error = true;
        return false;
    }
    let body = tail[rfc::GRPC_LPM_HEADER_LEN..];
    let len_i64 = len_val as i64;
    guard body.len >= len_i64 else { return false; }

    guard out.try_set(body[..len_i64]) else { return false; }
    out_compressed = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;
    p.read_pos = goose_core::add_sat_i64(p.read_pos, goose_core::add_sat_i64(rfc::GRPC_LPM_HEADER_LEN, len_i64));
    if p.read_pos >= p.buf.len {
        p.buf.clear();
        p.read_pos = 0;
    }
    return true;
}

// ---- gRPC-Web Framing (Trailers-in-Body) ---------------------------------

// Encodes gRPC-Web trailers frame into body payload with flag 0x80, including optional
// `grpc-status-details-bin` (`details`) and custom trailers. Rolls back `out` on overflow.
fn encode_web_trailers_full<B>(
    status:         StatusCode,
    message:        const u8[:],
    details:        const ErrorDetail[:],
    extra_trailers: const Metadata[:],
    out:            B&,
) -> bool {
    var trailer_body: u8[..16384] = [];
    trailer_body.append("grpc-status: ");
    let code = status_to_code(status);
    code.format_u32_dec(trailer_body);
    trailer_body.append("\r\n");

    if message.len > 0 {
        let cap_limit = goose_core::sub_sat_i64(goose_core::sub_sat_i64(trailer_body.cap, trailer_body.len), 18);
        if cap_limit > 0 {
            var enc_msg: u8[..8192] = [];
            encode_message(message, enc_msg, cap_limit);
            if enc_msg.len > 0 {
                trailer_body.append("grpc-message: ");
                trailer_body.append(enc_msg[..]);
                trailer_body.append("\r\n");
            }
        }
    }

    if details.len > 0 {
        var st_tmp = error(status, message);
        for &d in details {
            let _ = st_tmp.details.try_push(d);
        }
        var details_b64: u8[..6000] = [];
        if encode_status_details_bin(st_tmp, details_b64) && details_b64.len > 0 {
            let mark_d = trailer_body.len;
            if !trailer_body.try_append("grpc-status-details-bin: ")
                || !trailer_body.try_append(details_b64[..])
                || !trailer_body.try_append("\r\n") {
                trailer_body.resize(mark_d, 0);
            }
        }
    }

    for &m in extra_trailers {
        guard grpc_internal::is_valid_custom_metadata(m.key[..], m.value[..]) else { continue; }
        let mark = trailer_body.len;
        if !trailer_body.try_append(m.key[..]) || !trailer_body.try_append(": ") ||
            !trailer_body.try_append(m.value[..]) || !trailer_body.try_append("\r\n") {
            trailer_body.resize(mark, 0);
        }
    }

    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };
    var tr_hdr: u8[..8] = [];
    tr_hdr.push(rfc::GRPC_WEB_FLAG_TRAILERS);
    tr_hdr.append_u32_be(trailer_body.len as u32);
    guard out.try_append(tr_hdr[..]) && out.try_append(trailer_body[..]) else {
        return false;
    }
    committed = true;
    return true;
}

fn encode_web_trailers_with_meta<B>(
    status:         StatusCode,
    message:        const u8[:],
    extra_trailers: const Metadata[:],
    out:            B&,
) {
    let empty_details: ErrorDetail[0] = [];
    let _ = encode_web_trailers_full(status, message, empty_details[..], extra_trailers, out);
}

fn encode_web_trailers<B>(status: StatusCode, message: const u8[:], out: B&) {
    let empty_details:  ErrorDetail[0] = [];
    let empty_trailers: Metadata[0]    = [];
    let _ = encode_web_trailers_full(status, message, empty_details[..], empty_trailers[..], out);
}

// Decodes a gRPC-Web frame (distinguishing data messages from trailer frames).
//
// Example:
//   wire = [0x80, 0x00, 0x00, 0x00, 0x0B, "grpc-status"], offset = 0
//   returns: total_len = 16, ok = true, out_is_trailers = true, out_compressed = false
fn decode_web_frame<B>(
    wire:            const u8[:],
    offset:          u32,
    out:             B&,
    out_is_trailers: bool&,
    out_compressed:  bool&,
) -> u32, bool {
    let off = offset as i64;
    guard off <= wire.len else { return 0, false; }
    let rem = wire[off..];
    guard rem.len >= 5 else { return 0, false; }

    let flag = rem[0];
    guard (flag & ~(rfc::GRPC_FLAG_COMPRESSED | rfc::GRPC_WEB_FLAG_TRAILERS)) == 0 else { return 0, false; }

    let len_val = goose_core::read_be_u32(rem, 1);
    let body = rem[5..];
    guard len_val <= 0xFFFFFFFA && body.len >= (len_val as i64) else { return 0, false; }
    guard out.try_set(body[..(len_val as i64)]) else { return 0, false; }
    out_is_trailers = (flag & rfc::GRPC_WEB_FLAG_TRAILERS) != 0;
    out_compressed = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;

    return goose_core::add_sat_u64(5, len_val) as u32, true;
}

// Parses gRPC-Web body trailers block (HTTP/1-style headers) into status, message,
// custom trailers, and `grpc-status-details-bin` error details.
//
// Example:
//   trailer_bytes = "grpc-status: 0\r\ngrpc-message: OK\r\n"
//   returns: true, out_status = StatusCode.Ok, out_message = "OK"
fn parse_web_trailers_full<B>(
    trailer_bytes: const u8[:],
    out_status:    StatusCode&,
    out_message:   B&,
    out_trailers:  http::HeaderMap&,
    out_details:   ErrorDetail[..4]&,
) -> bool {
    var tmp_status = StatusCode.Ok;
    var rem = trailer_bytes;
    var saw_status_key:     bool       = false;
    var found_valid_status: bool       = false;
    var tmp_msg:            u8[..256]  = [];
    var tmp_details_b64:    u8[..6000] = [];
    var tmp_trailers = http::HeaderMap { .. };
    var tmp_details: ErrorDetail[..4] = [];

    while rem.len > 0 {
        let line_raw, rest, ok_nl = rem.split_once_byte('\n');
        guard ok_nl else { return false; }
        let line, ok_cr = line_raw.strip_suffix("\r");
        guard ok_cr else { return false; }
        if line.len > 0 {
            guard grpc_internal::parse_web_trailer_line(
                line, saw_status_key, found_valid_status, tmp_status, tmp_msg, tmp_details_b64, tmp_trailers,
            ) else {
                return false;
            }
        }
        rem = rest;
    }

    guard found_valid_status else { return false; }
    if tmp_details_b64.len > 0 {
        guard decode_status_details(tmp_details_b64[..], tmp_status, tmp_status, tmp_msg, tmp_details) else {
            return false;
        }
    }
    guard out_message.try_set(tmp_msg[..]) else { return false; }
    out_status = tmp_status;
    out_trailers = tmp_trailers;
    out_details.clear();
    for &d in tmp_details {
        let _ = out_details.try_push(d);
    }
    return true;
}

// Parses gRPC-Web body trailers block (HTTP/1-style headers) to extract status and message.
//
// Example:
//   trailer_bytes = "grpc-status: 0\r\ngrpc-message: OK\r\n"
//   returns: true, out_status = StatusCode.Ok, out_message = "OK"
fn parse_web_trailers<B>(
    trailer_bytes: const u8[:],
    out_status:    StatusCode&,
    out_message:   B&,
) -> bool {
    var tmp_tr = http::HeaderMap { .. };
    var tmp_det: ErrorDetail[..4] = [];
    return parse_web_trailers_full(trailer_bytes, out_status, out_message, tmp_tr, tmp_det);
}

// ---- gRPC-Web Text Base64 Codec -----------------------------------------

// Encodes binary LPM wire stream into standard Base64 for application/grpc-web-text.
fn encode_web_text<B>(binary_lpm: const u8[:], out: B&) {
    core::base64_encode(binary_lpm, out);
}

// Decodes application/grpc-web-text Base64 stream into raw binary LPM stream.
// Supports both single Base64 blocks and concatenated 4-byte-aligned padded chunks.
//
// Example:
//   b64_stream = "AAAAAAA="
//   returns: true, out = [0, 0, 0, 0, 0]
// Invariant(grpc-web-text-chunks): Splits Base64 decoding on 4-byte quantum boundaries carrying
// '=' padding so concatenated gRPC-Web-Text frames decode strictly.
fn decode_web_text<B>(b64_stream: const u8[:], out: B&) -> bool {
    let total = b64_stream.len;
    guard (total & 3) == 0 else { return false; }
    out.clear();
    if total == 0 {
        return true;
    }

    var committed = false;
    defer if !committed { out.clear(); };

    var seg_start: i64     = 0;
    var chunk_buf: u8[>..] = [];
    var q:         i64     = 0;
    let limit = total - 4;
    while q <= limit {
        guard q >= 0 && seg_start >= 0 && seg_start <= q else { return false; }
        let b2 = b64_stream[q + 2];
        let b3 = b64_stream[q + 3];
        q += 4;
        if b3 == '=' || b2 == '=' || q == total {
            chunk_buf.clear();
            guard core::base64_decode(b64_stream[seg_start..q], chunk_buf)
                && out.try_append(chunk_buf[..]) else {
                return false;
            }
            seg_start = q;
        }
    }
    committed = true;
    return true;
}

// ---- Zero-Copy Base-128 Varint Protobuf Wire Primitives -----------------

const PB_WIRE_VARINT:   u32 = 0;
const PB_WIRE_I64:      u32 = 1;
const PB_WIRE_LEN:      u32 = 2;
const PB_WIRE_I32:      u32 = 5;
const PB_MAX_FIELD_NUM: u32 = 0x1FFFFFFF;

// Reads a Base-128 Varint from `wire` starting at `idx`.
// Advances `idx` only when a complete, valid 64-bit varint is decoded.
//
// Example:
//   wire = [0xAC, 0x02], idx = 0
//   returns: val = 300, ok = true, idx = 2
fn pb_read_varint(wire: const u8[:], idx: i64&) -> u64, bool {
    let pos = idx;
    guard pos >= 0 && pos < wire.len else { return 0, false; }
    let tail = wire[pos..];
    var result = 0 as u64;
    for step in 10 {
        guard step < tail.len else { return 0, false; }
        let b = tail[step];
        if step == 9 && b > 1 { return 0, false; }
        result = grpc_internal::merge_varint_septet(result, b, (step * 7) as u64);
        if (b & 0x80) == 0 {
            idx = pos + step + 1;
            return result, true;
        }
    }
    return 0, false;
}

// Appends a Base-128 Varint representation of `val` into `out`.
fn pb_write_varint<B>(val: u64, out: B&) -> bool {
    var tmp: u8[..16] = [];
    var v = val;
    while v >= 0x80 {
        tmp.push(((v & 0x7F) as u8) | 0x80);
        v = v >> 7;
    }
    tmp.push((v & 0x7F) as u8);
    return out.try_append(tmp[..]);
}

// Advances `idx` past a single Protobuf field value of type `wire_type`.
// Leaves `idx` unchanged if the field is truncated or `wire_type` is unsupported.
//
// Example:
//   wire = [0x03, 'a', 'b', 'c'], idx = 0, wire_type = 2
//   returns: true, idx = 4
fn pb_skip_field(wire: const u8[:], idx: i64&, wire_type: u32) -> bool {
    let rem = goose_core::sub_sat_i64(wire.len, idx);
    guard idx >= 0 && rem > 0 else { return false; }
    if wire_type == PB_WIRE_VARINT {
        var cur = idx;
        let _, ok = pb_read_varint(wire, cur);
        if ok { idx = cur; }
        return ok;
    }
    if wire_type == PB_WIRE_I64 {
        guard rem >= 8 else { return false; }
        idx = goose_core::add_sat_i64(idx, 8);
        return true;
    }
    if wire_type == PB_WIRE_LEN {
        var cur = idx;
        let len_u64, ok = pb_read_varint(wire, cur);
        let tail = goose_core::sub_sat_i64(wire.len, cur);
        guard ok && len_u64 <= (tail as u64) else { return false; }
        idx = goose_core::add_sat_i64(cur, len_u64 as i64);
        return true;
    }
    if wire_type == PB_WIRE_I32 {
        guard rem >= 4 else { return false; }
        idx = goose_core::add_sat_i64(idx, 4);
        return true;
    }
    return false;
}

// Scans Protobuf TLV records in `wire` and returns the varint value for `field_num`.
//
// Example:
//   wire = [0x08, 0x96, 0x01], field_num = 1
//   returns: val = 150, ok = true
// Defense(pb-tag-bounds): Validates shifted 64-bit field numbers are within 1..PB_MAX_FIELD_NUM
// before narrowing to u32, preventing field 0 acceptance and wrap aborts.
fn pb_read_varint_field(wire: const u8[:], field_num: u32) -> u64, bool {
    guard field_num >= 1 && field_num <= PB_MAX_FIELD_NUM else { return 0, false; }
    let wire_len = wire.len;
    var idx:   i64  = 0;
    var found: bool = false;
    var best = 0 as u64;
    while idx < wire_len {
        let tag, ok_tag = pb_read_varint(wire, idx);
        let raw_fnum = tag >> 3;
        guard ok_tag && raw_fnum >= 1 && raw_fnum <= PB_MAX_FIELD_NUM else { return 0, false; }
        let fnum = raw_fnum as u32;
        let wtype = (tag & 0x07) as u32;
        if fnum == field_num {
            guard wtype == PB_WIRE_VARINT else { return 0, false; }
            let val, ok_val = pb_read_varint(wire, idx);
            guard ok_val else { return 0, false; }
            best = val;
            found = true;
        } else {
            guard pb_skip_field(wire, idx, wtype) else { return 0, false; }
        }
    }
    return best, found;
}

// Encodes a Protobuf varint field (`wire_type = 0`) for `field_num` into `out`.
fn pb_write_varint_field<B>(field_num: u32, val: u64, out: B&) -> bool {
    guard field_num >= 1 && field_num <= PB_MAX_FIELD_NUM else { return false; }
    let tag = goose_core::shl_sat_u64(field_num, 3) | (PB_WIRE_VARINT as u64);
    let total_len = goose_core::add_sat_u64(
        grpc_internal::protowire_varint_len(tag),
        grpc_internal::protowire_varint_len(val),
    ) as i64;
    let needed = goose_core::add_sat_i64(out.len, total_len);
    guard needed <= out.cap else { return false; }
    let _ = pb_write_varint(tag, out);
    return pb_write_varint(val, out);
}

// Scans Protobuf TLV records in `wire` and returns a zero-copy byte slice for `field_num`.
//
// Example:
//   wire = [0x0A, 0x05, 'A', 'l', 'i', 'c', 'e'], field_num = 1
//   returns: slice = "Alice", ok = true
fn pb_read_bytes_field(wire: const u8[:], field_num: u32) -> const u8[:], bool {
    guard field_num >= 1 && field_num <= PB_MAX_FIELD_NUM else { return "", false; }
    let wire_len = wire.len;
    var idx:        i64  = 0;
    var found:      bool = false;
    var best_start: i64  = 0;
    var best_end:   i64  = 0;
    while idx < wire_len {
        let tag, ok_tag = pb_read_varint(wire, idx);
        let raw_fnum = tag >> 3;
        guard ok_tag && raw_fnum >= 1 && raw_fnum <= PB_MAX_FIELD_NUM else { return "", false; }
        let fnum = raw_fnum as u32;
        let wtype = (tag & 0x07) as u32;
        if fnum == field_num {
            guard wtype == PB_WIRE_LEN else { return "", false; }
            let len_u64, ok_len = pb_read_varint(wire, idx);
            guard ok_len && idx >= 0 && idx <= wire_len && len_u64 <= ((wire_len - idx) as u64) else {
                return "", false;
            }
            best_start = idx;
            idx += len_u64 as i64;
            best_end = idx;
            found = true;
        } else {
            guard pb_skip_field(wire, idx, wtype) else { return "", false; }
        }
    }
    guard best_start >= 0 && best_start <= best_end && best_end <= wire_len else { return "", false; }
    return wire[best_start..best_end], found;
}

// Encodes a length-delimited Protobuf string/bytes field (`wire_type = 2`) into `out`.
fn pb_write_bytes_field<B>(field_num: u32, payload: const u8[:], out: B&) -> bool {
    guard field_num >= 1 && field_num <= PB_MAX_FIELD_NUM else { return false; }
    var hdr_tmp: u8[..32] = [];
    let tag = goose_core::shl_sat_u64(field_num, 3) | (PB_WIRE_LEN as u64);
    let _ = pb_write_varint(tag, hdr_tmp);
    let _ = pb_write_varint(payload.len as u64, hdr_tmp);
    return grpc_internal::append_pb_header_and_payload(hdr_tmp[..], payload, out);
}
