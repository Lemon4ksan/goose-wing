// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/3 Frame Codec & Stream Invariants (RFC 9114 §7) ===
//
// Module map:
//   core frames -> parse_frame_header / encode_{frame_header,data_frame,headers_frame,push_promise}
//   control     -> {encode,parse}_{settings_frame,goaway_frame,cancel_push,max_push_id,origin_frame}
//   ext/WT      -> {encode,parse}_priority_update_{request,push} / *_wt_{uni,bidi}_stream_header
//
// Usage:
//   let hdr, ok = http3::parse_frame_header(src, 0);
//   let wrote = http3::encode_data_frame(out, payload);

// Deterministic zero-allocation HTTP/3 Frame Codec and Stream Invariant Enforcer.
// Conforms to RFC 9114 Section 7 (HTTP/3 Framing) and RFC 9204 Section 5.
namespace wing_http3;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.h3_quic;
import http.priority;
import quic.packet;
import .internal;
import .types;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Frame Header Encoding & Decoding --------------------------------------

// Parses an HTTP/3 frame header (Type: VarInt, Length: VarInt).
//
// Example:
//   src = [0x00, 0x05], offset = 0
//   returns: FrameHeader { frame_type: 0, payload_len: 5, header_len: 2 }, true
// Defense(frame-chop-zero-consume): Rejects truncated H3 frame varints without advancing cursor
// (RFC 9114 Section 7.1).
checkfree fn parse_frame_header(src: const u8[:], offset: u64) -> FrameHeader, bool {
    let ftype, off1, ok1 = rfc::decode_varint(src, offset);
    guard ok1 else { return FrameHeader { .. }, false; }

    let plen, off2, ok2 = rfc::decode_varint(src, off1);
    guard ok2 else { return FrameHeader { .. }, false; }

    return FrameHeader {
        frame_type:  ftype,
        payload_len: plen,
        header_len:  off2 - offset,
    }, true;
}

// Encodes an HTTP/3 frame header (Type: VarInt, Length: VarInt) into buffer.
fn encode_frame_header<B>(out: B&, frame_type: u64, payload_len: u64) -> bool {
    var hdr: u8[..16] = [];
    let ok_t = rfc::encode_varint(frame_type, hdr);
    let ok_l = rfc::encode_varint(payload_len, hdr);
    guard ok_t && ok_l else { return false; }
    let empty: u8[0] = [];
    return h3_internal::append_h3_frame_parts(out, hdr[..], empty[..]);
}

// Encodes an HTTP/3 frame header into the caller-owned slice `out` and returns bytes written (0 on failure).
fn encode_frame_header_into(out: u8[:], frame_type: u64, payload_len: u64) -> i64 {
    var sink = core::new_slice_sink(out);
    guard encode_frame_header(sink, frame_type, payload_len) else { return 0; }
    return sink.len;
}

// ---- DATA & HEADERS Frames (RFC 9114 Sections 7.2.1 and 7.2.2) --------------

// Encodes a DATA frame (Type 0x00).
fn encode_data_frame<B>(out: B&, data: const u8[:]) -> bool {
    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, rfc::H3_FRAME_DATA, data.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], data);
}

// Encodes a header + DATA frame into the caller-owned slice `out`; returns bytes written (0 on failure).
fn encode_data_frame_into(out: u8[:], data: const u8[:]) -> i64 {
    var sink = core::new_slice_sink(out);
    guard encode_data_frame(sink, data) else { return 0; }
    return sink.len;
}

// Encodes a HEADERS frame (Type 0x01).
fn encode_headers_frame<B>(out: B&, qpack_field_section: const u8[:]) -> bool {
    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, rfc::H3_FRAME_HEADERS, qpack_field_section.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], qpack_field_section);
}

// Encodes a PUSH_PROMISE frame (Type 0x05, RFC 9114 Section 7.2.5).
fn encode_push_promise<B>(out: B&, push_id: u64, qpack_field_section: const u8[:]) -> bool {
    var pid_buf: u8[..8] = [];
    guard rfc::encode_varint(push_id, pid_buf) else { return false; }
    let plen = (pid_buf.len as u64) + (qpack_field_section.len as u64);
    var hdr: u8[..24] = [];
    guard encode_frame_header(hdr, rfc::H3_FRAME_PUSH_PROMISE, plen) else { return false; }
    hdr.append(pid_buf[..]);
    return h3_internal::append_h3_frame_parts(out, hdr[..], qpack_field_section);
}

// ---- SETTINGS Frame (RFC 9114 Section 7.2.4 & RFC 9204 Section 5) -----------

inline fn append_setting_kv(out: u8[..128]&, id: u64, val: u64, skip_zero: bool = false) -> bool {
    if skip_zero && val == 0 { return true; }
    return rfc::encode_varint(id, out) && rfc::encode_varint(val, out);
}

// Encodes a SETTINGS frame (Type 0x04).
fn encode_settings_frame<B>(out: B&, settings: const rfc::H3Settings&) -> bool {
    // RFC 9220 Section 3: WebSockets Upgrade over HTTP/3 - SETTINGS_ENABLE_CONNECT_PROTOCOL value MUST be 0 or 1.
    guard settings.enable_connect_protocol <= 1 &&
          settings.h3_datagram <= 1 &&
          settings.enable_webtransport <= 1 else {
        return false;
    }

    var payload: u8[..128] = [];
    guard append_setting_kv(payload, rfc::H3_SETTING_QPACK_MAX_TABLE_CAPACITY, settings.qpack_max_table_capacity) &&
          append_setting_kv(payload, rfc::H3_SETTING_MAX_FIELD_SECTION_SIZE, settings.max_field_section_size) &&
          append_setting_kv(payload, rfc::H3_SETTING_QPACK_BLOCKED_STREAMS, settings.qpack_blocked_streams) &&
          append_setting_kv(payload, rfc::H3_SETTING_ENABLE_CONNECT_PROTOCOL, settings.enable_connect_protocol, true) &&
          append_setting_kv(payload, rfc::H3_SETTING_H3_DATAGRAM, settings.h3_datagram, true) &&
          append_setting_kv(payload, rfc::H3_SETTINGS_ENABLE_WEBTRANSPORT, settings.enable_webtransport, true) &&
          append_setting_kv(
              payload, rfc::H3_SETTINGS_WEBTRANSPORT_MAX_SESSIONS,
              settings.webtransport_max_sessions, true,
          ) else {
              return false;
          }

    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, rfc::H3_FRAME_SETTINGS, payload.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], payload[..]);
}

// Parses and validates a SETTINGS frame payload.
// Returns (H3Settings, error_code):
// - H3_ERR_NO_ERROR (0x0100) on success
// - H3_ERR_EXCESSIVE_LOAD (0x0107) on oversized payload (> `max_payload_size`)
// - H3_ERR_SETTINGS_ERROR (0x0109) on duplicate settings or forbidden HTTP/2 settings (0x02..0x05)
// - H3_ERR_FRAME_ERROR (0x0106) on truncated payload.
//
// Example:
//   payload = [0x06, 0x40, 0x00]
//   returns: H3Settings { max_field_section_size: 0, .. }, H3_ERR_NO_ERROR (0x0100)
fn parse_settings_frame(
    payload:          const u8[:],
    max_payload_size: i64 = 256,
) -> rfc::H3Settings, u64 {
    var settings = rfc::H3Settings { .. };
    guard payload.len <= max_payload_size else {
        return settings, rfc::H3_ERR_EXCESSIVE_LOAD;
    }

    var offset:   i64        = 0;
    var seen_ids: u64[..128] = [];

    for _ in payload.len {
        if offset >= payload.len { break; }
        let id, off1, ok1 = rfc::decode_varint(payload, offset as u64);
        guard ok1 else { return rfc::H3Settings { .. }, rfc::H3_ERR_FRAME_ERROR; }

        let val, off2, ok2 = rfc::decode_varint(payload, off1);
        guard ok2 else { return rfc::H3Settings { .. }, rfc::H3_ERR_FRAME_ERROR; }

        offset = off2 as i64;

        guard !rfc::is_h2_reserved_setting_in_h3(id) &&
              h3_internal::record_setting_identifier(seen_ids, id) &&
              h3_internal::apply_parsed_h3_setting(id, val, settings) else {
            return rfc::H3Settings { .. }, rfc::H3_ERR_SETTINGS_ERROR;
        }
    }

    return settings, rfc::H3_ERR_NO_ERROR;
}

// ---- GOAWAY, CANCEL_PUSH, and MAX_PUSH_ID Frames ---------------------------

inline fn encode_varint_payload_frame<B>(out: B&, frame_type: u64, val: u64) -> bool {
    var payload: u8[..8] = [];
    guard rfc::encode_varint(val, payload) else { return false; }
    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, frame_type, payload.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], payload[..]);
}

// Encodes a GOAWAY frame (Type 0x07).
fn encode_goaway_frame<B>(out: B&, stream_id: u64) -> bool {
    return encode_varint_payload_frame(out, rfc::H3_FRAME_GOAWAY, stream_id);
}

// Parses a GOAWAY frame payload.
//
// Example:
//   payload = [0x04]
//   returns: stream_id = 4, true
checkfree fn parse_goaway_frame(payload: const u8[:]) -> u64, bool {
    let stream_id, off, ok = rfc::decode_varint(payload, 0);
    guard ok && off == (payload.len as u64) else { return 0, false; }
    return stream_id, true;
}

// Encodes a CANCEL_PUSH frame (Type 0x03).
fn encode_cancel_push<B>(out: B&, push_id: u64) -> bool {
    return encode_varint_payload_frame(out, rfc::H3_FRAME_CANCEL_PUSH, push_id);
}

// Parses a CANCEL_PUSH frame payload.
//
// Example:
//   payload = [0x02]
//   returns: push_id = 2, true
checkfree fn parse_cancel_push(payload: const u8[:]) -> u64, bool {
    let push_id, off, ok = rfc::decode_varint(payload, 0);
    guard ok && off == (payload.len as u64) else { return 0, false; }
    return push_id, true;
}

// Encodes a MAX_PUSH_ID frame (Type 0x0D).
fn encode_max_push_id<B>(out: B&, push_id: u64) -> bool {
    return encode_varint_payload_frame(out, rfc::H3_FRAME_MAX_PUSH_ID, push_id);
}

// Parses a MAX_PUSH_ID frame payload.
//
// Example:
//   payload = [0x08]
//   returns: push_id = 8, true
checkfree fn parse_max_push_id(payload: const u8[:]) -> u64, bool {
    let push_id, off, ok = rfc::decode_varint(payload, 0);
    guard ok && off == (payload.len as u64) else { return 0, false; }
    return push_id, true;
}

// ---- RFC 9218 PRIORITY_UPDATE Frames for HTTP/3 ----------------------------

inline fn encode_priority_update_frame<B>(
    out:        B&,
    frame_type: u64,
    elem_id:    u64,
    prio:       const http::PriorityParam&,
) -> bool {
    guard prio.urgency <= 7 else { return false; }
    var payload: u8[..64] = [];
    guard rfc::encode_varint(elem_id, payload) else { return false; }
    http::serialize_priority(prio, payload);
    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, frame_type, payload.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], payload[..]);
}

// RFC 9218 Section 7.2: HTTP/3 PRIORITY_UPDATE Frame - Request-stream Prioritized Element ID MUST be a client-initiated bidirectional stream ID.
fn encode_priority_update_request<B>(out: B&, stream_id: u64, prio: const http::PriorityParam&) -> bool {
    guard (stream_id & 0x03) == 0 else { return false; }
    return encode_priority_update_frame(out, rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST, stream_id, prio);
}

// Parses a PRIORITY_UPDATE frame for a request stream (RFC 9218 Section 7.2).
// Returns (prioritized_stream_id, PriorityParam, ok).
//
// Example:
//   payload = [0x04, 'u', '=', '3']
//   returns: stream_id = 4, prio = { urgency: 3, incremental: false }, ok = true
fn parse_priority_update_request(
    payload:             const u8[:],
    default_incremental: bool = false,
) -> u64, http::PriorityParam, bool {
    let default_prio = http::PriorityParam { urgency: 3, incremental: default_incremental };
    guard payload.len > 0 else { return 0, default_prio, false; }
    let stream_id, off, ok = rfc::decode_varint(payload, 0);
    let off_i = off as i64;
    guard ok && off_i >= 0 && off_i <= payload.len else { return 0, default_prio, false; }
    let parsed, ok_prio = h3_internal::parse_h3_priority_field_value(payload[off_i..], default_incremental);
    guard ok_prio else { return stream_id, default_prio, false; }
    return stream_id, parsed, true;
}

// Encodes a PRIORITY_UPDATE frame for a push stream (RFC 9218 Section 7.2, Type 0xF0701).
fn encode_priority_update_push<B>(out: B&, push_id: u64, prio: const http::PriorityParam&) -> bool {
    return encode_priority_update_frame(out, rfc::H3_FRAME_PRIORITY_UPDATE_PUSH, push_id, prio);
}

// Parses a PRIORITY_UPDATE frame for a push stream (RFC 9218 Section 7.2).
//
// Example:
//   payload = [0x01, 'u', '=', '5']
//   returns: push_id = 1, prio = { urgency: 5, incremental: false }, ok = true
fn parse_priority_update_push(
    payload:             const u8[:],
    default_incremental: bool = false,
) -> u64, http::PriorityParam, bool {
    let default_prio = http::PriorityParam { urgency: 3, incremental: default_incremental };
    guard payload.len > 0 else { return 0, default_prio, false; }
    let push_id, off, ok = rfc::decode_varint(payload, 0);
    let off_i = off as i64;
    guard ok && off_i >= 0 && off_i <= payload.len else { return 0, default_prio, false; }
    let parsed, ok_prio = h3_internal::parse_h3_priority_field_value(payload[off_i..], default_incremental);
    guard ok_prio else { return push_id, default_prio, false; }
    return push_id, parsed, true;
}

// RFC 8336 Section 2.1: Syntax - Encodes an ORIGIN frame (Type 0x0c) containing ASCII-Origin entries.
fn encode_origin_frame<B>(out: B&, origins: const (const u8[:])[:]) -> bool {
    var payload: u8[..2048] = [];
    for &org in origins {
        guard h3_internal::is_valid_ascii_origin(org) &&
              org.len <= 0xFFFF &&
              payload.len + 2 + org.len <= payload.cap else {
            return false;
        }
        payload.append_u16_be(org.len as u16);
        payload.append(org);
    }
    var hdr: u8[..16] = [];
    guard encode_frame_header(hdr, rfc::H3_FRAME_ORIGIN, payload.len as u64) else { return false; }
    return h3_internal::append_h3_frame_parts(out, hdr[..], payload[..]);
}

// RFC 8336 Section 2.1: Syntax - Each Origin-Entry is a serialized ASCII-Origin containing printable ASCII bytes.
// Rejects truncated 2-byte big-endian Origin-Len, 0-length entries, or non-VCHAR octets.
//
// Example:
//   payload = [0x00, 0x06, 'e', 'x', '.', 'c', 'o', 'm']
//   returns: true, out_origins = ["ex.com"]
fn parse_origin_frame(payload: const u8[:], out_origins: u8[..128][..16]&) -> bool {
    let saved_len = out_origins.len;
    var committed = false;
    defer if !committed { out_origins.resize(saved_len); };

    var rem = payload;
    while rem.len > 0 {
        guard rem.len >= 2 else { return false; }
        let olen = goose_core::read_be_u16(rem, 0) as i64;
        let after_hdr = rem[2..];
        guard olen > 0 && olen <= 128 && olen <= after_hdr.len else {
            return false;
        }
        let raw_origin = after_hdr[..olen];
        guard h3_internal::is_valid_ascii_origin(raw_origin) else { return false; }
        var entry: u8[..128] = [];
        guard entry.try_set(raw_origin) && out_origins.try_push(entry) else {
            return false;
        }
        rem = after_hdr[olen..];
    }
    committed = true;
    return true;
}

// Encodes an HTTP/3 Datagram payload with Quarter Stream ID (RFC 9297 Section 2.1).
fn encode_h3_datagram<B>(out: B&, stream_id: u64, payload: const u8[:]) -> bool {
    guard (stream_id & 0x03) == 0 && stream_id <= rfc::QUIC_VARINT_MAX else { return false; }
    let qid = stream_id >> 2;
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard rfc::encode_varint(qid, out) && out.try_append(payload) else { return false; }
    committed = true;
    return true;
}

// Decodes an HTTP/3 Datagram payload into `(stream_id, payload, ok)` (RFC 9297 Section 2.1).
//
// Example:
//   wire = "\x01hi"
//   returns: stream_id = 4, payload = "hi", ok = true
fn decode_h3_datagram(wire: const u8[:]) -> u64, const u8[:], bool {
    guard wire.len > 0 else { return 0, wire[..0], false; }
    let qid, off, ok = rfc::decode_varint(wire, 0);
    guard ok && qid <= (rfc::QUIC_VARINT_MAX >> 2) else { return 0, wire[..0], false; }
    let start_i = off as i64;
    guard start_i >= 0 && start_i <= wire.len else { return 0, wire[..0], false; }
    return qid << 2, wire[start_i..], true;
}

// Encodes a WebTransport unidirectional stream preamble (`0x54` || `session_id`).
fn encode_wt_uni_stream_header<B>(out: B&, session_id: u64) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard rfc::encode_varint(rfc::STREAM_TYPE_WEBTRANSPORT, out) &&
          rfc::encode_varint(session_id, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a WebTransport bidirectional stream signal header (`0x41` || `session_id`).
fn encode_wt_bidi_stream_header<B>(out: B&, session_id: u64) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard rfc::encode_varint(rfc::WEBTRANSPORT_BIDI_SIGNAL, out) &&
          rfc::encode_varint(session_id, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes a WebTransport bidirectional stream header (`0x41` || `session_id`), advancing `idx`.
// Restores `idx` on failure.
//
// Example:
//   data = "\x40\x41\x04body", idx = 0
//   returns: session_id = 4, ok = true, idx = 3
fn decode_wt_bidi_stream_header(data: const u8[:], idx: i64&) -> u64, bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard saved_idx >= 0 && saved_idx < data.len else { return 0, false; }
    let sig, off1, ok1 = rfc::decode_varint(data, saved_idx as u64);
    guard ok1 && sig == rfc::WEBTRANSPORT_BIDI_SIGNAL else { return 0, false; }
    let sid, off2, ok2 = rfc::decode_varint(data, off1);
    let end_i = off2 as i64;
    guard ok2 && end_i >= 0 && end_i <= data.len else { return 0, false; }
    idx = end_i;
    committed = true;
    return sid, true;
}
