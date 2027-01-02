// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/3 Connection Coordinator & Stream Multiplexer (RFC 9114) ===
//
// Module map:
//   lifecycle -> new_{client,server}_connection / encode_client_preambles / close_connection
//   streams   -> open_request_stream / handle_stream_data / send_{request,response}_*
//   priority  -> apply_stream_priority / select_next_tx_stream
//
// Usage:
//   var conn = http3::new_client_connection(settings);
//   let sid, ok = http3::open_request_stream(conn);

// Deterministic zero-allocation HTTP/3 Connection Coordinator and Stream Multiplexer.
// Conforms to RFC 9114 (HTTP/3), RFC 9204 (QPACK), and RFC 9000 (QUIC Streams).
namespace wing_http3;

import std;
import core;
import rfc.h3_quic;
import http.headers;
import http.priority;
import quic.packet;
import rfc.huffman;
import .internal;
import .types;
import .framing;
import .qpack_codec;
import .qpack_internal;
import .qpack;
import .stream_internal;
import .connection_internal;

namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// RFC 9110 Section 15 & RFC 9114 Section 4.2: Response status bounds for HTTP/3 (excluding 101).
const H3_STATUS_MIN:                 i32 = 100;
const H3_STATUS_MAX:                 i32 = 599;
const H3_STATUS_SWITCHING_PROTOCOLS: i32 = 101;

// ---- Connection Constructors & Push Control --------------------------------

fn new_client_connection(
    settings:             const rfc::H3Settings&,
    strict_stream_errors: bool = false,
) -> Connection {
    let max_blk = min(settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
    return Connection {
        role:                 ConnRole.Client,
        strict_stream_errors: strict_stream_errors,
        local_settings:       settings,
        qpack_dec_table:      new_qpack_table(settings.qpack_max_table_capacity, max_blk, 0),
        qpack_table:          new_qpack_table(settings.qpack_max_table_capacity, max_blk, 0),
        ..
    };
}

fn new_server_connection(
    settings:             const rfc::H3Settings&,
    strict_stream_errors: bool = false,
) -> Connection {
    let max_blk = min(settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
    return Connection {
        role:                 ConnRole.Server,
        strict_stream_errors: strict_stream_errors,
        local_settings:       settings,
        qpack_dec_table:      new_qpack_table(settings.qpack_max_table_capacity, max_blk, 0),
        qpack_table:          new_qpack_table(settings.qpack_max_table_capacity, max_blk, 0),
        ..
    };
}

// Releases all pooled QPACK blocked-stream and large-body buffers owned by `conn` and marks it closed.
fn close_connection(conn: Connection&) {
    for &s in conn.streams {
        h3_internal::release_stream_large_bufs(s);
    }
    qpack_release_all_blocked(conn.qpack_table);
    qpack_release_all_blocked(conn.qpack_dec_table);
    conn.state = ConnState.Closed;
}

// RFC 9114 Section 7.2.7: MAX_PUSH_ID - A MAX_PUSH_ID frame cannot reduce the maximum push ID.
fn send_max_push_id<B>(conn: Connection&, max_push_id: u64, out: B&) -> bool {
    guard conn.role == ConnRole.Client && conn.state != ConnState.Closed else { return false; }
    guard !conn.max_push_id_sent || max_push_id >= conn.max_push_id_advertised else { return false; }
    guard encode_max_push_id(out, max_push_id) else { return false; }
    conn.max_push_id_sent = true;
    conn.max_push_id_advertised = max_push_id;
    return true;
}

// ---- Preamble & Unidirectional Stream Creation -----------------------------

fn encode_h3_preambles_with_settings<B1, B2, B3>(
    settings: const rfc::H3Settings&,
    out_ctrl: B1&,
    out_qenc: B2&,
    out_qdec: B3&,
) -> bool {
    let saved_ctrl = out_ctrl.len;
    let saved_enc = out_qenc.len;
    let saved_dec = out_qdec.len;
    var committed = false;
    defer if !committed {
        out_ctrl.resize(saved_ctrl);
        out_qenc.resize(saved_enc);
        out_qdec.resize(saved_dec);
    };

    guard rfc::encode_varint(rfc::H3_STREAM_CONTROL, out_ctrl) &&
          encode_settings_frame(out_ctrl, settings) &&
          rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, out_qenc) &&
          rfc::encode_varint(rfc::H3_STREAM_QPACK_DECODER, out_qdec) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes client preambles for control, QPACK encoder, and QPACK decoder streams.
fn encode_client_preambles<B1, B2, B3>(
    conn:          Connection&,
    out_ctrl:      B1&,
    out_qpack_enc: B2&,
    out_qpack_dec: B3&,
) -> bool {
    guard encode_h3_preambles_with_settings(
        conn.local_settings, out_ctrl, out_qpack_enc, out_qpack_dec,
    ) else { return false; }
    conn.local_settings_sent = true;
    return true;
}

// Encodes server preambles for control, QPACK encoder, and QPACK decoder streams.
fn encode_server_preambles(
    conn:     const Connection&,
    out_ctrl: u8[..128]&,
    out_qenc: u8[..16]&,
    out_qdec: u8[..16]&,
) -> bool {
    return encode_h3_preambles_with_settings(conn.local_settings, out_ctrl, out_qenc, out_qdec);
}

// ---- Request Stream Lifecycle ----------------------------------------------

// Finds an existing stream or returns false.
fn find_stream_idx(conn: const Connection&, stream_id: u64) -> i32, bool {
    for &s, i in conn.streams {
        if s.stream_id == stream_id {
            return i as i32, true;
        }
    }
    return -1, false;
}

// Allocates a new client request stream (0, 4, 8, ...).
fn open_request_stream(conn: Connection&) -> u64, bool {
    guard conn.state == ConnState.Active || conn.state == ConnState.Connecting else {
        return 0, false;
    }

    let sid = conn.next_bidi_stream_id;
    if conn.goaway_received && sid >= conn.goaway_max_stream_id {
        return 0, false;
    }

    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    var slot_idx: i32 = -1;
    for &s, i in conn.streams {
        if s.state == StreamState.Closed && !s.reset_pending &&
           !qpack_is_stream_blocked(dec_tbl, s.stream_id) {
            slot_idx = i as i32;
            break;
        }
    }

    let ent = StreamEntry {
        stream_id:         sid,
        kind:              StreamKind.Request,
        state:             StreamState.Open,
        headers_sent:      false,
        headers_received:  false,
        trailers_received: false,
        fin_sent:          false,
        fin_received:      false,
        status_code:       0,
        body_received_len: 0,
        content_length:    -1,
        received_body:     [],
    };

    if slot_idx >= 0 && slot_idx < conn.streams.len {
        h3_internal::release_stream_large_bufs(conn.streams[slot_idx]);
        guard slot_idx < conn.streams.len else { return 0, false; }
        conn.streams[slot_idx] = ent;
    } else {
        guard conn.streams.try_push(ent) else { return 0, false; }
    }

    conn.next_bidi_stream_id += 4;
    return sid, true;
}

fn finish_qpack_headers_frame<B>(
    tbl:          QpackTable&,
    stream_id:    u64,
    base:         u64,
    max_dyn_abs:  u64,
    used_any_dyn: bool,
    body_fields:  const u8[:],
    out:          B&,
) -> bool {
    var qpack_payload: u8[..16384] = [];
    return prepend_qpack_section_prefix(
        tbl, stream_id, base, max_dyn_abs, used_any_dyn, qpack_payload,
    ) && qpack_payload.try_append(body_fields) &&
        encode_headers_frame(out, qpack_payload[..]);
}

inline fn mark_stream_fin_sent(st: StreamEntry&) {
    st.fin_sent = true;
    st.state = if st.fin_received { StreamState.Closed } else { StreamState.HalfClosedLocal };
}

// RFC 9114 Section 4.1: HTTP Message Framing - Encodes a single client request HEADERS frame with atomic QPACK rollback on overflow.
fn send_request_headers<B>(
    conn:          Connection&,
    stream_id:     u64,
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    extra_headers: const http::HeaderMap&,
    end_stream:    bool,
    out:           B&,
) -> bool {
    guard conn.role == ConnRole.Client && conn.state != ConnState.Closed else { return false; }
    guard !(conn.goaway_received && stream_id >= conn.goaway_max_stream_id) else { return false; }
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    guard !conn.streams[s_idx].headers_sent && !conn.streams[s_idx].fin_sent else { return false; }

    var enc_tbl .= conn.qpack_static_only_tbl;
    if conn.local_qpack_enc_activated {
        enc_tbl .= conn.qpack_table;
    }
    let saved_out_len = out.len;
    let saved_enc_len = conn.encoder_stream_buf.len;
    let saved_tbl = enc_tbl;
    var committed = false;
    defer if !committed {
        out.resize(saved_out_len);
        conn.encoder_stream_buf.resize(saved_enc_len);
        enc_tbl = saved_tbl;
    };

    let base = enc_tbl.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    var body_fields: u8[..16384] = [];

    guard encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":method", method,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":scheme", scheme,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":authority", authority,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":path", path,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && h3_internal::encode_h3_extra_headers(
        enc_tbl, stream_id, base, extra_headers,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn,
    ) else {
        return false;
    }

    guard finish_qpack_headers_frame(
        enc_tbl, stream_id, base, max_dyn_abs, used_any_dyn, body_fields[..], out,
    ) else {
        return false;
    }

    guard s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    let _ = st.req_method.try_set(method);
    let _ = st.req_scheme.try_set(scheme);
    st.headers_sent = true;
    if end_stream {
        mark_stream_fin_sent(st);
    }
    committed = true;
    return true;
}

// Configures local QPACK dynamic table capacity from peer SETTINGS_QPACK_MAX_TABLE_CAPACITY
// and emits the Set Dynamic Table Capacity instruction onto `conn.encoder_stream_buf` (RFC 9204 Section 4.3.1).
// RFC 9204 Section 4.5.1.1: RIC arithmetic uses the peer's advertised maximum table
// capacity, not the chosen local capacity and not our own decoder limit.
inline fn qpack_encoder_max_capacity(conn: const Connection&, fallback: u64) -> u64 {
    if conn.peer_settings_received {
        return conn.peer_settings.qpack_max_table_capacity;
    }
    return fallback;
}

fn activate_qpack_dynamic_table(conn: Connection&, new_cap: u64) -> bool {
    let peer_max = qpack_encoder_max_capacity(conn, new_cap);
    if !conn.local_qpack_enc_activated {
        conn.qpack_dec_table = conn.qpack_table;
        let max_blk = min(conn.local_settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
        conn.qpack_table = new_qpack_table(peer_max, max_blk, 0);
        conn.local_qpack_enc_activated = true;
    } else {
        conn.qpack_table.max_capacity_bytes = peer_max;
    }
    if conn.peer_settings_received {
        conn.qpack_table.max_blocked = min(conn.peer_settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
    }
    return encode_qpack_set_capacity(conn.qpack_table, new_cap, conn.encoder_stream_buf);
}

// Encodes an Extended CONNECT request HEADERS frame with `:protocol` (RFC 9220 Section 3).
fn send_extended_connect_request<B>(
    conn:          Connection&,
    stream_id:     u64,
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    protocol:      const u8[:],
    extra_headers: const http::HeaderMap&,
    end_stream:    bool,
    out:           B&,
) -> bool {
    guard conn.role == ConnRole.Client && conn.state != ConnState.Closed && protocol.len > 0 else {
        return false;
    }
    if conn.peer_settings_received {
        guard conn.peer_settings.enable_connect_protocol > 0 else { return false; }
    }
    guard !(conn.goaway_received && stream_id >= conn.goaway_max_stream_id) else { return false; }
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    guard !conn.streams[s_idx].headers_sent && !conn.streams[s_idx].fin_sent else { return false; }

    var enc_tbl .= conn.qpack_static_only_tbl;
    if conn.local_qpack_enc_activated {
        enc_tbl .= conn.qpack_table;
    }
    let saved_out_len = out.len;
    let saved_enc_len = conn.encoder_stream_buf.len;
    let saved_tbl = enc_tbl;
    var committed = false;
    defer if !committed {
        out.resize(saved_out_len);
        conn.encoder_stream_buf.resize(saved_enc_len);
        enc_tbl = saved_tbl;
    };

    let base = enc_tbl.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    var body_fields: u8[..16384] = [];

    guard encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":method", "CONNECT",
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":protocol", protocol,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":scheme", scheme,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":authority", authority,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":path", path,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, true,
    ) && h3_internal::encode_h3_extra_headers(
        enc_tbl, stream_id, base, extra_headers,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn,
    ) else {
        return false;
    }
    guard finish_qpack_headers_frame(
        enc_tbl, stream_id, base, max_dyn_abs, used_any_dyn, body_fields[..], out,
    ) else {
        return false;
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    let _ = st.req_method.try_set("CONNECT");
    let _ = st.req_scheme.try_set(scheme);
    let _ = st.req_protocol.try_set(protocol);
    st.is_webtransport = protocol.eq_ascii_fold(rfc::WEBTRANSPORT_PROTOCOL);
    st.headers_sent = true;
    if end_stream {
        mark_stream_fin_sent(st);
    }
    committed = true;
    return true;
}

// Encodes trailing HEADERS on an open client request stream and marks local FIN (RFC 9114 §4.1).
fn send_request_trailers<B>(
    conn:      Connection&,
    stream_id: u64,
    trailers:  const http::HeaderMap&,
    out:       B&,
) -> bool {
    guard conn.role == ConnRole.Client && conn.state != ConnState.Closed else { return false; }
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    guard conn.streams[s_idx].headers_sent && !conn.streams[s_idx].fin_sent else { return false; }

    var enc_tbl .= conn.qpack_static_only_tbl;
    if conn.local_qpack_enc_activated {
        enc_tbl .= conn.qpack_table;
    }
    let saved_out_len = out.len;
    let saved_enc_len = conn.encoder_stream_buf.len;
    let saved_tbl = enc_tbl;
    var committed = false;
    defer if !committed {
        out.resize(saved_out_len);
        conn.encoder_stream_buf.resize(saved_enc_len);
        enc_tbl = saved_tbl;
    };

    guard encode_h3_response_trailers(conn, enc_tbl, stream_id, trailers, out) else {
        return false;
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    mark_stream_fin_sent(conn.streams[s_idx]);
    committed = true;
    return true;
}

// Encodes a DATA frame on an open request stream.
fn send_request_data<B>(
    conn:       Connection&,
    stream_id:  u64,
    data:       const u8[:],
    end_stream: bool,
    out:        B&,
) -> bool {
    guard conn.role == ConnRole.Client && conn.state != ConnState.Closed else { return false; }
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    guard st.headers_sent && !st.fin_sent else { return false; }

    let ok_frame = encode_data_frame(out, data);
    guard ok_frame else { return false; }

    if end_stream {
        mark_stream_fin_sent(st);
    }
    return true;
}

// ---- Inbound Control, Validation & Stream Ingress --------------------------

// Handles frames received on the peer control stream.
fn handle_peer_control_frame(conn: Connection&, hdr: const FrameHeader&, payload: const u8[:]) -> u64 {
    // First frame on Control Stream MUST be SETTINGS (RFC 9114 §6.2.1 & §7.2.4)
    if !conn.peer_settings_received {
        if hdr.frame_type != rfc::H3_FRAME_SETTINGS {
            return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_MISSING_SETTINGS);
        }
        let parsed_settings, set_err = parse_settings_frame(payload, h3_internal::H3_MAX_SETTINGS_PAYLOAD_SIZE);
        guard set_err == rfc::H3_ERR_NO_ERROR else {
            return h3_internal::fail_h3_conn(conn, set_err);
        }
        conn.peer_settings = parsed_settings;
        conn.peer_settings_received = true;
        conn.state = ConnState.Active;
        return rfc::H3_ERR_NO_ERROR;
    }

    // Subsequent strictly forbidden frames on control stream (RFC 9114 §7.2.1, §7.2.2, §7.2.5, §7.2.8)
    guard rfc::is_allowed_on_control_stream(hdr.frame_type) && hdr.frame_type != rfc::H3_FRAME_SETTINGS else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }

    if hdr.frame_type == rfc::H3_FRAME_GOAWAY {
        let max_sid, ok_ga = parse_goaway_frame(payload);
        guard ok_ga else {
            return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
        // RFC 9114 Section 7.2.6: GOAWAY - Clients receive client-bidi stream IDs; servers receive push IDs.
        if (conn.role == ConnRole.Client && (max_sid & 0x03) != 0) ||
           (conn.goaway_received && max_sid > conn.goaway_max_stream_id) {
            return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
        }
        if conn.goaway_received && max_sid == conn.goaway_max_stream_id {
            conn.control_glitch_count = min(conn.control_glitch_count, 0xFFFFFFFE) + 1;
            guard conn.control_glitch_count <= conn.max_control_glitches else {
                return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
        }
        conn.goaway_received = true;
        conn.goaway_max_stream_id = max_sid;
        conn.state = ConnState.Draining;
        return rfc::H3_ERR_NO_ERROR;
    }

    if hdr.frame_type == rfc::H3_FRAME_CANCEL_PUSH {
        let push_id, ok_cp = parse_cancel_push(payload);
        guard ok_cp else {
            return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
        if conn.role == ConnRole.Server {
            guard conn.has_received_max_push_id && push_id <= conn.max_push_id_received &&
                h3_internal::has_promised_push_id(conn, push_id) else {
                return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
            }
            return rfc::H3_ERR_NO_ERROR;
        }
        guard conn.max_push_id_sent && push_id <= conn.max_push_id_advertised else {
            return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
        }
        return rfc::H3_ERR_NO_ERROR;
    }

    return h3_internal::handle_peer_extended_control_frame(conn, hdr.frame_type, payload);
}

fn record_pending_priority(conn: Connection&, stream_id: u64, prio: const http::PriorityParam&) {
    for i in conn.pending_priorities.len {
        if conn.pending_priorities[i].stream_id == stream_id {
            conn.pending_priorities[i].priority = prio;
            return;
        }
    }
    let n = conn.pending_priorities.len;
    if n >= conn.pending_priorities.cap && conn.pending_priorities.cap > 0 {
        let last = n - 1;
        for i in last {
            let nxt = i + 1;
            guard nxt < n else { break; }
            conn.pending_priorities[i] = conn.pending_priorities[nxt];
        }
        conn.pending_priorities.resize(last);
    }
    let _ = conn.pending_priorities.try_push(PendingStreamPriority {
        stream_id: stream_id,
        priority:  prio,
    });
}

fn apply_pending_priority(conn: Connection&, entry: StreamEntry&) {
    var found: i64 = -1;
    let n = conn.pending_priorities.len;
    for i in n {
        if conn.pending_priorities[i].stream_id == entry.stream_id {
            found = i;
            break;
        }
    }
    guard found >= 0 && found < n && n == conn.pending_priorities.len else { return; }
    entry.priority = conn.pending_priorities[found].priority;
    entry.priority_updated = true;
    let last = n - 1;
    if found < last {
        conn.pending_priorities[found] = conn.pending_priorities[last];
    }
    conn.pending_priorities.resize(last);
}

// Defense(h3-wt-server-bidi): A client allocates peer-initiated WebTransport bidi streams only
// when both sides enabled WebTransport; other server bidi streams fail H3_STREAM_CREATION.
fn get_or_create_bidi_stream(conn: Connection&, stream_id: u64) -> i32, u64 {
    let s_idx, found = find_stream_idx(conn, stream_id);
    if found {
        return s_idx, rfc::H3_ERR_NO_ERROR;
    }
    if conn.role == ConnRole.Client {
        let wt_enabled = conn.local_settings.enable_webtransport > 0 &&
            conn.peer_settings.enable_webtransport > 0;
        guard wt_enabled && ((stream_id & 0x03) == 1) else {
            return -1, h3_internal::fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
        }
    }
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    var reuse_slot: i32 = -1;
    for &s, i in conn.streams {
        if s.state == StreamState.Closed && !s.reset_pending &&
           !qpack_is_stream_blocked(dec_tbl, s.stream_id) {
            reuse_slot = i as i32;
            break;
        }
    }
    var ent = StreamEntry {
        stream_id:         stream_id,
        kind:              StreamKind.Request,
        state:             StreamState.Open,
        headers_sent:      false,
        headers_received:  false,
        trailers_received: false,
        fin_sent:          false,
        fin_received:      false,
        status_code:       0,
        body_received_len: 0,
        content_length:    -1,
        received_body:     [],
    };
    apply_pending_priority(conn, ent);
    if reuse_slot >= 0 && reuse_slot < conn.streams.len {
        h3_internal::release_stream_large_bufs(conn.streams[reuse_slot]);
        guard reuse_slot < conn.streams.len else {
            return -1, h3_internal::fail_h3_conn(conn, rfc::H3_ERR_INTERNAL);
        }
        conn.streams[reuse_slot] = ent;
        return reuse_slot, rfc::H3_ERR_NO_ERROR;
    }
    guard conn.streams.try_push(ent) else {
        return -1, rfc::H3_ERR_EXCESSIVE_LOAD;
    }
    return (conn.streams.len - 1) as i32, rfc::H3_ERR_NO_ERROR;
}

fn finalize_h3_header_validation(
    conn:     Connection&,
    s_idx:    i32,
    counts:   const h3_internal::H3HeaderCounts&,
    auth_val: const u8[:],
    host_val: const u8[:],
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if conn.role == ConnRole.Client && st.status_code >= 100 &&
       st.status_code < 200 && st.content_length >= 0 {
        return h3_internal::fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if counts.pseudo_authority > 0 && counts.host > 0 && !auth_val.eq_ascii_fold(host_val) {
        return h3_internal::fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if conn.role == ConnRole.Server && !counts.is_connect &&
       counts.pseudo_authority == 0 && counts.host == 0 {
        return h3_internal::fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let ok_pseudos = h3_internal::validate_h3_pseudo_headers(
        conn.role, counts.pseudo_status, counts.pseudo_method,
        counts.pseudo_scheme, counts.pseudo_path, counts.pseudo_authority,
        counts.is_connect, counts.pseudo_protocol,
    );
    let bad_asterisk = conn.role == ConnRole.Server && st.req_path[..] == "*" &&
        st.req_method[..] != "OPTIONS";
    guard ok_pseudos && !bad_asterisk else {
        return h3_internal::fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if conn.role == ConnRole.Server || st.status_code >= 200 {
        st.headers_received = true;
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_h3_headers<F>(conn: Connection&, s_idx: i32, fields: const F&) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    var seen_regular = false;
    var counts = h3_internal::H3HeaderCounts { .. };
    var auth_val: u8[..256] = [];
    var host_val: u8[..256] = [];
    conn.streams[s_idx].content_length = -1;

    for &field in fields {
        let h_err = h3_internal::validate_single_h3_header(
            conn, s_idx, field, seen_regular, counts, auth_val, host_val,
        );
        guard h_err == rfc::H3_ERR_NO_ERROR else { return h_err; }
    }
    return finalize_h3_header_validation(conn, s_idx, counts, auth_val[..], host_val[..]);
}

inline fn handle_bidi_stream_fin(conn: Connection&, s_idx: i32, stream_id: u64) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    st.fin_received = true;
    st.state = if st.fin_sent { StreamState.Closed } else { StreamState.HalfClosedRemote };
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if !qpack_is_stream_blocked(dec_tbl, stream_id) {
        return h3_internal::check_bidi_stream_fin_complete(conn, s_idx);
    }
    return rfc::H3_ERR_NO_ERROR;
}

// Handles incoming raw bytes on a given stream.
fn handle_stream_data(
    conn:      Connection&,
    stream_id: u64,
    is_bidi:   bool,
    data:      const u8[:],
    fin:       bool,
) -> u64 {
    guard stream_id <= rfc::QUIC_VARINT_MAX else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
    }
    if !is_bidi {
        return h3_internal::handle_uni_stream_data(conn, stream_id, data, fin);
    }

    // RFC 9114 Section 6.1: HTTP/3 does not use server-initiated bidirectional streams.
    // Client-initiated bidirectional streams have (stream_id & 0x03) == 0.
    // WebTransport permits server-initiated bidirectional streams with (stream_id & 0x03) == 1.
    let is_client_bidi = (stream_id & 0x03) == 0;
    let wt_enabled = conn.local_settings.enable_webtransport > 0 &&
        conn.peer_settings.enable_webtransport > 0;
    let is_server_wt_bidi = conn.role == ConnRole.Client &&
        wt_enabled && ((stream_id & 0x03) == 1);
    guard is_client_bidi || is_server_wt_bidi else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
    }

    let s_idx, err = get_or_create_bidi_stream(conn, stream_id);
    guard err == rfc::H3_ERR_NO_ERROR && s_idx >= 0 && s_idx < conn.streams.len else {
        return err;
    }

    let st .= conn.streams[s_idx];
    guard !st.fin_received else {
        return h3_internal::fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if st.reset_pending || st.state == StreamState.Closed {
        return rfc::H3_ERR_NO_ERROR;
    }
    if is_server_wt_bidi {
        return h3_internal::handle_server_wt_bidi_stream(conn, s_idx, data, fin);
    }

    let f_err = h3_internal::handle_bidi_stream_frames(conn, s_idx, data, fin);
    guard f_err == rfc::H3_ERR_NO_ERROR else { return f_err; }

    if fin {
        return handle_bidi_stream_fin(conn, s_idx, stream_id);
    }
    return rfc::H3_ERR_NO_ERROR;
}

// ---- Stream Inspection Accessors & Server Response Encoding ----------------

fn get_status_code(conn: const Connection&, stream_id: u64) -> i32, bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len && conn.streams[s_idx].headers_received {
        return conn.streams[s_idx].status_code, true;
    }
    return 0, false;
}

fn get_response_body(conn: const Connection&, stream_id: u64) -> const u8[:], bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len {
        return h3_internal::get_stream_body_slice(conn.streams[s_idx]), true;
    }
    return "", false;
}

fn drain_response_body(conn: Connection&, stream_id: u64, out: u8[>..]&) -> i64 {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return 0; }
    return h3_internal::drain_stream_body_slice(conn.streams[s_idx], out);
}

fn copy_h3_header_map(src: const http::HeaderMap&, out_map: http::HeaderMap&) -> bool {
    out_map.clear();
    for &e in src.entries {
        if !http::append_header(out_map, http::entry_name(src, e), http::entry_value(src, e)) {
            out_map.clear();
            return false;
        }
    }
    return true;
}

fn copy_stream_headers(conn: const Connection&, stream_id: u64, out_headers: http::HeaderMap&) -> bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len && conn.streams[s_idx].headers_received else {
        return false;
    }
    return copy_h3_header_map(conn.streams[s_idx].headers, out_headers);
}

fn copy_stream_trailers(conn: const Connection&, stream_id: u64, out_trailers: http::HeaderMap&) -> bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len && conn.streams[s_idx].trailers_received else {
        return false;
    }
    return copy_h3_header_map(conn.streams[s_idx].trailers, out_trailers);
}

fn is_stream_finished(conn: const Connection&, stream_id: u64) -> bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len {
        return conn.streams[s_idx].fin_received;
    }
    return false;
}

// Encodes a server HTTP/3 response (HEADERS + optional DATA + optional trailing HEADERS) onto `out` (RFC 9114 §4.1).
inline fn is_valid_h3_response_status(status_code: i32) -> bool {
    return status_code >= H3_STATUS_MIN &&
           status_code <= H3_STATUS_MAX &&
           status_code != H3_STATUS_SWITCHING_PROTOCOLS;
}

fn encode_h3_response_trailers<B>(
    conn:      Connection&,
    enc_tbl:   QpackTable&,
    stream_id: u64,
    trailers:  const http::HeaderMap&,
    out:       B&,
) -> bool {
    let tr_base = enc_tbl.insert_count;
    var tr_max_dyn = 0 as u64;
    var tr_used_dyn = false;
    var tr_fields: u8[..16384] = [];
    guard h3_internal::encode_h3_extra_headers(
        enc_tbl, stream_id, tr_base, trailers,
        tr_fields, conn.encoder_stream_buf, tr_max_dyn, tr_used_dyn,
        h3_internal::H3ExtraHeaderRole.Trailers,
    ) else {
        return false;
    }
    return finish_qpack_headers_frame(
        enc_tbl, stream_id, tr_base, tr_max_dyn, tr_used_dyn, tr_fields[..], out,
    );
}

inline fn mark_h3_response_stream_sent(conn: Connection&, s_idx: i32) {
    guard s_idx >= 0 && s_idx < conn.streams.len else { return; }
    let st .= conn.streams[s_idx];
    st.headers_sent = true;
    mark_stream_fin_sent(st);
}

fn send_response_headers_body_and_trailers<B>(
    conn:          Connection&,
    stream_id:     u64,
    status_code:   i32,
    extra_headers: const http::HeaderMap&,
    body:          const u8[:],
    trailers:      const http::HeaderMap&,
    out:           B&,
) -> bool {
    guard is_valid_h3_response_status(status_code) else { return false; }
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }

    var enc_tbl .= conn.qpack_static_only_tbl;
    if conn.local_qpack_enc_activated {
        enc_tbl .= conn.qpack_table;
    }
    let saved_out_len = out.len;
    let saved_enc_len = conn.encoder_stream_buf.len;
    let saved_tbl = enc_tbl;
    var committed = false;
    defer if !committed {
        out.resize(saved_out_len);
        conn.encoder_stream_buf.resize(saved_enc_len);
        enc_tbl = saved_tbl;
    };

    var sc_str: u8[..16] = [];
    status_code.format_i64_dec(sc_str);

    let base = enc_tbl.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    var body_fields: u8[..16384] = [];

    guard encode_qpack_field_dynamic(
        enc_tbl, stream_id, base, ":status", sc_str[..],
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn, false,
    ) && h3_internal::encode_h3_extra_headers(
        enc_tbl, stream_id, base, extra_headers,
        body_fields, conn.encoder_stream_buf, max_dyn_abs, used_any_dyn,
    ) else {
        return false;
    }

    guard finish_qpack_headers_frame(
        enc_tbl, stream_id, base, max_dyn_abs, used_any_dyn, body_fields[..], out,
    ) else {
        return false;
    }

    if body.len > 0 {
        guard encode_data_frame(out, body) else { return false; }
    }
    if trailers.entries.len > 0 {
        guard encode_h3_response_trailers(conn, enc_tbl, stream_id, trailers, out) else {
            return false;
        }
    }
    mark_h3_response_stream_sent(conn, s_idx);
    h3_internal::mark_connect_tunnel_response(conn, s_idx, status_code);
    committed = true;
    return true;
}

// ---- RFC 9218 Extensible Stream Priority Scheduling ----------------------

fn apply_stream_priority(conn: Connection&, stream_id: u64, prio: const http::PriorityParam&) -> bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len {
        conn.streams[s_idx].priority = prio;
        conn.streams[s_idx].priority_updated = true;
        return true;
    }
    if conn.role == ConnRole.Server && (stream_id & 0x03) == 0 {
        record_pending_priority(conn, stream_id, prio);
        return true;
    }
    return false;
}

fn get_stream_priority(conn: const Connection&, stream_id: u64) -> http::PriorityParam, bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else {
        return http::priority_default(false), false;
    }
    return conn.streams[s_idx].priority, true;
}

// Selects the next writable request stream according to RFC 9218 Extensible Priorities.
// Scans streams with `tx_pending_bytes > 0`, selecting minimum `priority.urgency` (`0..7`),
// breaking ties by `stream_id` when `!priority.incremental` and by `last_scheduled_cycle`
// when `priority.incremental`.
fn select_next_tx_stream(conn: Connection&) -> u64, bool {
    let next_cycle = min(conn.sched_cycle, 0xFFFFFFFFFFFFFFFE) + 1;
    var best_idx: i64 = -1;
    for &s, i in conn.streams {
        if s.tx_pending_bytes > 0 {
            if best_idx < 0 || h3_internal::is_better_h3_tx_candidate(s, conn.streams[best_idx]) {
                best_idx = i;
            }
        }
    }
    guard best_idx >= 0 && best_idx < conn.streams.len else { return 0, false; }
    conn.sched_cycle = next_cycle;
    conn.streams[best_idx].last_scheduled_cycle = next_cycle;
    return conn.streams[best_idx].stream_id, true;
}

// Marks a reset-pending stream slot as fully retired so its slot can be reused.
fn retire_reset_stream(conn: Connection&, stream_id: u64) {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return; }
    if conn.streams[s_idx].state == StreamState.Closed {
        conn.streams[s_idx].reset_pending = false;
    }
}

// Cancels `stream_id`, releases QPACK/body state, and emits QPACK Stream Cancellation onto `decoder_stream_buf`.
fn cancel_request_stream(conn: Connection&, stream_id: u64) -> bool {
    let s_idx, found = find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    st.state = StreamState.Closed;
    st.reset_pending = true;
    h3_internal::release_stream_large_bufs(st);
    let _ = qpack_unblock_stream(conn.qpack_table, stream_id);
    let _ = qpack_unblock_stream(conn.qpack_dec_table, stream_id);
    return encode_qpack_stream_cancel(conn.decoder_stream_buf, stream_id);
}

inline fn flush_pending_conn_qpack_acks(conn: Connection&) {
    while conn.pending_qpack_acks.len > 0 && conn.pending_qpack_ack_rics.len == conn.pending_qpack_acks.len {
        let sid = conn.pending_qpack_acks[0];
        let ric = conn.pending_qpack_ack_rics[0];
        guard encode_qpack_section_ack(conn.decoder_stream_buf, sid) else { break; }
        if ric > conn.qpack_enc_acked_count {
            conn.qpack_enc_acked_count = ric;
        }
        let n = conn.pending_qpack_acks.len;
        for i in 1..n {
            let w = i - 1;
            guard w >= 0 && i < conn.pending_qpack_acks.len && i < conn.pending_qpack_ack_rics.len else { break; }
            conn.pending_qpack_acks[w] = conn.pending_qpack_acks[i];
            conn.pending_qpack_ack_rics[w] = conn.pending_qpack_ack_rics[i];
        }
        conn.pending_qpack_acks.resize(n - 1);
        conn.pending_qpack_ack_rics.resize(n - 1);
    }
}

// Drains queued outbound QPACK Decoder Stream instructions into `out`, returning bytes drained.
fn drain_qpack_decoder_stream(conn: Connection&, out: u8[>..]&) -> i64 {
    flush_pending_conn_qpack_acks(conn);
    let n = conn.decoder_stream_buf.len;
    if n > 0 {
        out.append(conn.decoder_stream_buf[..]);
        conn.decoder_stream_buf.clear();
        flush_pending_conn_qpack_acks(conn);
    }
    return n;
}

// Drains queued outbound QPACK Encoder Stream instructions into `out`, returning bytes drained.
fn drain_qpack_encoder_stream(conn: Connection&, out: u8[>..]&) -> i64 {
    let n = conn.encoder_stream_buf.len;
    if n > 0 {
        out.append(conn.encoder_stream_buf[..]);
        conn.encoder_stream_buf.clear();
    }
    return n;
}

// Returns the unidirectional push stream ID assigned to `push_id`, or `false` if not opened yet.
fn get_push_stream_id(conn: const Connection&, push_id: u64) -> u64, bool {
    for &s in conn.streams {
        if s.kind == StreamKind.Push && s.has_push_id && s.push_id == push_id {
            return s.stream_id, true;
        }
    }
    return 0, false;
}

// Emits a WebTransport bidirectional stream framing header when WebTransport is negotiated.
fn open_webtransport_bidi_stream<B>(conn: Connection&, session_id: u64, out_hdr: B&) -> u64, bool {
    guard conn.local_settings.enable_webtransport > 0 && conn.peer_settings.enable_webtransport > 0 else {
        return 0, false;
    }
    let saved_out_len = out_hdr.len;
    var committed = false;
    defer if !committed { out_hdr.resize(saved_out_len); };
    guard encode_wt_bidi_stream_header(out_hdr, session_id) else { return 0, false; }
    let sid, ok_sid = open_request_stream(conn);
    guard ok_sid else { return 0, false; }
    let s_idx, found = find_stream_idx(conn, sid);
    if found && s_idx >= 0 && s_idx < conn.streams.len {
        conn.streams[s_idx].kind = StreamKind.WebTransport;
        conn.streams[s_idx].is_webtransport = true;
        conn.streams[s_idx].wt_session_id = session_id;
    }
    committed = true;
    return sid, true;
}

// Emits a WebTransport unidirectional stream framing header when WebTransport is negotiated.
fn open_webtransport_uni_stream<B>(conn: const Connection&, session_id: u64, out_hdr: B&) -> bool {
    guard conn.local_settings.enable_webtransport > 0 && conn.peer_settings.enable_webtransport > 0 else {
        return false;
    }
    return encode_wt_uni_stream_header(out_hdr, session_id);
}
