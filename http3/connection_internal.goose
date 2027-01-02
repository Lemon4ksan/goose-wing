// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/3 Control, Push & Unidirectional Stream Internal Helpers ===
//
// Module map:
//   control/push -> handle_peer_extended_control_frame / has_promised_push_id
//   uni/QPACK    -> handle_uni_stream_data / is_qpack_{enc,dec}_instr_incomplete
//   resume/fin   -> pop_ready_blocked_qpack_stream / check_bidi_stream_fin_complete
//
// Usage:
//   let err = h3_internal::handle_uni_stream_data(conn, stream_id, data, fin);
//   let entry, ok = h3_internal::pop_ready_blocked_qpack_stream(conn.qpack_dec);

// Internal HTTP/3 control, push, and QPACK unidirectional stream state machines
// and blocked stream resumption helpers (RFC 9114, RFC 9204, RFC 9218).
namespace wing_h3_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.h3_quic;
import quic.packet;
import .internal;
import .types;
import .framing;
import .qpack_codec;
import .qpack_internal;
import .qpack;
import .stream_internal;

namespace core = wing_core;
namespace http3 = wing_http3;
namespace rfc = wing_rfc;

// ---- Control & Push Unidirectional Stream Processing -----------------------

fn handle_peer_origin_or_glitch(conn: http3::Connection&, frame_type: u64, payload: const u8[:]) -> u64 {
    if frame_type == rfc::H3_FRAME_ORIGIN {
        guard conn.role != http3::ConnRole.Server else {
            return rfc::H3_ERR_NO_ERROR;
        }
        guard http3::parse_origin_frame(payload, conn.peer_origins) else {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
        return rfc::H3_ERR_NO_ERROR;
    }

    conn.control_glitch_count = min(conn.control_glitch_count, 0xFFFFFFFE) + 1;
    guard conn.control_glitch_count <= conn.max_control_glitches else {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return rfc::H3_ERR_NO_ERROR;
}

// RFC 9218 Section 7: The PRIORITY_UPDATE Frame - Failure to parse the Priority Field Value in HTTP/3 is H3_GENERAL_PROTOCOL_ERROR.
// RFC 9218 Section 7.2: HTTP/3 PRIORITY_UPDATE Frame - Request-stream Prioritized Element ID MUST be a client-initiated bidirectional stream ID.
fn handle_peer_priority_update(conn: http3::Connection&, frame_type: u64, payload: const u8[:]) -> u64 {
    guard conn.role != http3::ConnRole.Client else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    let elem_id, off, ok_id = rfc::decode_varint(payload, 0);
    let off_i = off as i64;
    guard ok_id && off_i >= 0 && off_i <= payload.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    if frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST {
        guard (elem_id & 0x03) == 0 else {
            return fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
        }
        let prio, ok_pu = parse_h3_priority_field_value(payload[off_i..], false);
        guard ok_pu else {
            return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        let _ = http3::apply_stream_priority(conn, elem_id, prio);
        conn.control_glitch_count = min(conn.control_glitch_count, 0xFFFFFFFE) + 1;
        guard conn.control_glitch_count <= conn.max_control_glitches else {
            return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        return rfc::H3_ERR_NO_ERROR;
    }
    if !conn.has_received_max_push_id || elem_id > conn.max_push_id_received ||
       !has_promised_push_id(conn, elem_id) {
        return fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
    }
    let _, ok_pu = parse_h3_priority_field_value(payload[off_i..], false);
    guard ok_pu else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn handle_peer_extended_control_frame(conn: http3::Connection&, frame_type: u64, payload: const u8[:]) -> u64 {
    if frame_type == rfc::H3_FRAME_MAX_PUSH_ID {
        guard conn.role != http3::ConnRole.Client else {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
        }
        let max_pid, ok_mp = http3::parse_max_push_id(payload);
        guard ok_mp else {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
        if conn.has_received_max_push_id && max_pid < conn.max_push_id_received {
            return fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
        }
        conn.has_received_max_push_id = true;
        conn.max_push_id_received = max_pid;
        return rfc::H3_ERR_NO_ERROR;
    }

    if frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST ||
       frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_PUSH {
        return handle_peer_priority_update(conn, frame_type, payload);
    }

    return handle_peer_origin_or_glitch(conn, frame_type, payload);
}

fn has_opened_push_id(conn: const http3::Connection&, push_id: u64) -> bool {
    for id in conn.opened_push_ids {
        if id == push_id {
            return true;
        }
    }
    return false;
}

fn has_promised_push_id(conn: const http3::Connection&, push_id: u64) -> bool {
    for &rec in conn.promised_pushes {
        if rec.push_id == push_id {
            return true;
        }
    }
    return false;
}

inline fn h3_varint_wire_len(first: u8) -> i64 {
    return 1 << ((first >> 6) & 0x03);
}

fn find_pending_uni_header(conn: const http3::Connection&, stream_id: u64) -> i64 {
    for &p, i in conn.pending_uni_headers {
        if p.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn drop_pending_uni_header(conn: http3::Connection&, idx: i64) {
    guard idx >= 0 && idx < conn.pending_uni_headers.len else { return; }
    let last = conn.pending_uni_headers.len - 1;
    if idx != last {
        conn.pending_uni_headers[idx] = conn.pending_uni_headers[last];
    }
    conn.pending_uni_headers.resize(last);
}

fn store_pending_uni_header(conn: http3::Connection&, stream_id: u64, head: const u8[:]) -> bool {
    guard head.len > 0 && head.len <= 16 else { return false; }
    let idx = find_pending_uni_header(conn, stream_id);
    if idx >= 0 && idx < conn.pending_uni_headers.len {
        return conn.pending_uni_headers[idx].buf.try_set(head);
    }
    guard conn.pending_uni_headers.len < 16 else { return false; }
    guard conn.pending_uni_headers.try_push(PendingUniHeader { stream_id: stream_id }) else {
        return false;
    }
    let new_idx = conn.pending_uni_headers.len - 1;
    guard new_idx >= 0 && new_idx < conn.pending_uni_headers.len else { return false; }
    return conn.pending_uni_headers[new_idx].buf.try_set(head);
}

fn save_pending_uni_or_fail(
    conn:      http3::Connection&,
    stream_id: u64,
    head:      const u8[:],
    fin:       bool,
) -> i64, bool, u64 {
    if fin {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    guard store_pending_uni_header(conn, stream_id, head) else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return 0, false, rfc::H3_ERR_NO_ERROR;
}

fn is_push_uni_stream(conn: const http3::Connection&, stream_id: u64) -> bool {
    for id in conn.push_uni_streams {
        if id == stream_id {
            return true;
        }
    }
    return false;
}

fn swap_remove_u64_entry<B>(arr: B&, target: u64, remove_found: bool) -> bool {
    var found: i64 = -1;
    for id, i in arr {
        if id == target {
            found = i;
            break;
        }
    }
    guard found >= 0 else { return false; }
    let n = arr.len;
    if remove_found && found < n {
        let last = n - 1;
        if found < last {
            arr[found] = arr[last];
        }
        arr.resize(last);
    }
    return true;
}

fn remove_push_uni_stream(conn: http3::Connection&, stream_id: u64) {
    let _ = swap_remove_u64_entry(conn.push_uni_streams, stream_id, true);
}

fn find_reusable_h3_push_slot(conn: const http3::Connection&) -> i32 {
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    for &s, i in conn.streams {
        if s.state == http3::StreamState.Closed && !s.reset_pending &&
           !http3::qpack_is_stream_blocked(dec_tbl, s.stream_id) {
            return i as i32;
        }
    }
    return -1;
}

// RFC 9114 Section 6.2.2: Push Streams - Each push ID MUST only be used once in a push stream header.
fn open_push_stream_with_id(
    conn:      http3::Connection&,
    stream_id: u64,
    push_id:   u64,
) -> u64 {
    if conn.role == http3::ConnRole.Server {
        return fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
    }
    if !conn.max_push_id_sent || push_id > conn.max_push_id_advertised ||
       has_opened_push_id(conn, push_id) {
        return fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
    }

    guard conn.opened_push_ids.try_push(push_id) && conn.push_uni_streams.try_push(stream_id) else {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let reuse_slot = find_reusable_h3_push_slot(conn);
    let ent = http3::StreamEntry {
        stream_id:      stream_id,
        kind:           http3::StreamKind.Push,
        state:          http3::StreamState.Open,
        content_length: -1,
        push_id:        push_id,
        has_push_id:    true,
        ..
    };
    if reuse_slot >= 0 && reuse_slot < conn.streams.len {
        release_stream_large_bufs(conn.streams[reuse_slot]);
        guard reuse_slot < conn.streams.len else {
            return fail_h3_conn(conn, rfc::H3_ERR_INTERNAL);
        }
        conn.streams[reuse_slot] = ent;
    } else {
        guard conn.streams.try_push(ent) else {
            return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn process_peer_push_stream(
    conn:         http3::Connection&,
    stream_id:    u64,
    data:         const u8[:],
    start_offset: i64,
    fin:          bool = false,
) -> u64 {
    guard start_offset >= 0 && start_offset <= data.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    let s_idx, found = http3::find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_INTERNAL);
    }
    let rem = data[start_offset..];
    if rem.len > 0 || fin {
        let f_err = handle_bidi_stream_frames(conn, s_idx, rem, fin);
        guard f_err == rfc::H3_ERR_NO_ERROR else { return f_err; }
    }
    if fin {
        guard s_idx >= 0 && s_idx < conn.streams.len else {
            return fail_h3_conn(conn, rfc::H3_ERR_INTERNAL);
        }
        let st .= conn.streams[s_idx];
        st.fin_received = true;
        st.state = http3::StreamState.Closed;
        var dec_tbl .= conn.qpack_table;
        if conn.local_qpack_enc_activated {
            dec_tbl .= conn.qpack_dec_table;
        }
        if !http3::qpack_is_stream_blocked(dec_tbl, stream_id) {
            return check_bidi_stream_fin_complete(conn, s_idx);
        }
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn is_known_h3_control_frame(frame_type: u64) -> bool {
    return frame_type == rfc::H3_FRAME_SETTINGS
        || frame_type == rfc::H3_FRAME_GOAWAY
        || frame_type == rfc::H3_FRAME_CANCEL_PUSH
        || frame_type == rfc::H3_FRAME_MAX_PUSH_ID
        || frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST
        || frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_PUSH
        || frame_type == rfc::H3_FRAME_ORIGIN;
}

inline fn check_control_frame_header_bounds(conn: http3::Connection&, hdr: const http3::FrameHeader&) -> u64 {
    if !conn.peer_settings_received {
        if hdr.frame_type != rfc::H3_FRAME_SETTINGS {
            return fail_h3_conn(conn, rfc::H3_ERR_MISSING_SETTINGS);
        }
    } else if !rfc::is_allowed_on_control_stream(hdr.frame_type) || hdr.frame_type == rfc::H3_FRAME_SETTINGS {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if hdr.frame_type == rfc::H3_FRAME_GOAWAY
        || hdr.frame_type == rfc::H3_FRAME_CANCEL_PUSH
        || hdr.frame_type == rfc::H3_FRAME_MAX_PUSH_ID {
        if hdr.payload_len == 0 || hdr.payload_len > 8 {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
    } else if hdr.frame_type == rfc::H3_FRAME_SETTINGS && hdr.payload_len > H3_MAX_SETTINGS_PAYLOAD_SIZE {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    } else if is_known_h3_control_frame(hdr.frame_type)
        && goose_core::add_sat_u64(hdr.header_len, hdr.payload_len) > 16384 {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    return rfc::H3_ERR_NO_ERROR;
}

// Consumes one chunk of control-frame payload or unknown-frame bytes, advancing `offset`.
// Leaves `offset` unchanged on invalid bounds.
//
// Example:
//   ctrl_stage = SkipUnknownPayload, ctrl_remaining = 4, buf = "abcd", offset = 0
//   returns: (H3_ERR_NO_ERROR, false), offset = 4
fn step_peer_control_payload(conn: http3::Connection&, buf: const u8[:], offset: i64&) -> u64, bool {
    let cur = offset;
    guard cur >= 0 && cur <= buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
    }
    let avail = (buf.len - cur) as u64;
    let take = min(conn.ctrl_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
    }
    let skip_only = conn.ctrl_stage == http3::H3CtrlRxStage.SkipUnknownPayload;
    if !skip_only {
        guard conn.ctrl_partial_buf.try_append(buf[cur..next_pos]) else {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
        }
    }
    offset = next_pos;
    conn.ctrl_remaining = goose_core::sub_sat_u64(conn.ctrl_remaining, take as u64);
    guard conn.ctrl_remaining == 0 else { return rfc::H3_ERR_NO_ERROR, false; }

    conn.ctrl_stage = http3::H3CtrlRxStage.ReadHeader;
    if skip_only {
        let g_err = handle_peer_origin_or_glitch(conn, conn.ctrl_frame_type, "");
        return g_err, g_err != rfc::H3_ERR_NO_ERROR;
    }
    let hdr = http3::FrameHeader {
        frame_type: conn.ctrl_frame_type, payload_len: conn.ctrl_partial_buf.len as u64, header_len: 0,
    };
    var pay_copy: u8[..16384] = [];
    let _ = pay_copy.try_set(conn.ctrl_partial_buf[..]);
    conn.ctrl_partial_buf.clear();
    let c_err = http3::handle_peer_control_frame(conn, hdr, pay_copy[..]);
    return c_err, c_err != rfc::H3_ERR_NO_ERROR;
}

// Parses and dispatches one control stream frame or payload chunk at `offset`.
//
// Example:
//   buf = [0x04, 0x00], offset = 0
//   returns: (H3_ERR_NO_ERROR, false), offset = 2
fn step_peer_control_frame(conn: http3::Connection&, buf: const u8[:], offset: i64&) -> u64, bool {
    if conn.ctrl_stage != http3::H3CtrlRxStage.ReadHeader {
        return step_peer_control_payload(conn, buf, offset);
    }
    var hdr = http3::FrameHeader { .. };
    let rstate = read_h3_varint_hdr_step(conn.ctrl_hdr_buf, buf, offset, hdr);
    if rstate == H3VarintHdrReadState.Error {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
    }
    if rstate == H3VarintHdrReadState.NeedMore {
        return rfc::H3_ERR_NO_ERROR, true;
    }
    let pre_err = check_control_frame_header_bounds(conn, hdr);
    guard pre_err == rfc::H3_ERR_NO_ERROR else { return pre_err, true; }

    conn.ctrl_frame_type = hdr.frame_type;
    conn.ctrl_remaining = hdr.payload_len;
    conn.ctrl_partial_buf.clear();
    if hdr.payload_len == 0 {
        let c_err = http3::handle_peer_control_frame(conn, hdr, "");
        return c_err, c_err != rfc::H3_ERR_NO_ERROR;
    }
    if is_known_h3_control_frame(hdr.frame_type) {
        conn.ctrl_stage = http3::H3CtrlRxStage.ReadPayload;
    } else {
        conn.ctrl_stage = http3::H3CtrlRxStage.SkipUnknownPayload;
    }
    return rfc::H3_ERR_NO_ERROR, false;
}

fn process_peer_control_stream(conn: http3::Connection&, data: const u8[:], start_offset: i64) -> u64 {
    guard start_offset >= 0 && start_offset <= data.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    let buf = data[start_offset..];
    var offset = 0;
    for _ in buf.len {
        if offset >= buf.len { break; }
        let c_err, done = step_peer_control_frame(conn, buf, offset);
        if done { return c_err; }
    }
    return rfc::H3_ERR_NO_ERROR;
}

// ---- Blocked QPACK Stream Resumption & Uni Stream Demux --------------------

fn pop_ready_blocked_qpack_stream(tbl: http3::QpackTable&) -> BlockedStreamEntry, bool {
    var found: i64 = -1;
    let n = tbl.blocked_streams.len;
    for i in n {
        let entry = tbl.blocked_streams[i];
        if !has_blocked_stream_before(tbl.blocked_streams[..], i, entry.stream_id) &&
           entry.req_insert_count <= tbl.insert_count {
            found = i;
            break;
        }
    }
    guard found >= 0 && found < n && n == tbl.blocked_streams.len else {
        return BlockedStreamEntry { .. }, false;
    }
    let entry = tbl.blocked_streams[found];
    for k in (found + 1)..n {
        let w = k - 1;
        guard w >= 0 && k < tbl.blocked_streams.len else { break; }
        tbl.blocked_streams[w] = tbl.blocked_streams[k];
    }
    tbl.blocked_streams.resize(n - 1);
    return entry, true;
}

fn check_bidi_stream_fin_complete(conn: http3::Connection&, s_idx: i32) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if !st.headers_received {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_REQUEST_INCOMPLETE);
    }
    let sc = st.status_code;
    let is_head = conn.role == http3::ConnRole.Client && st.req_method[..] == "HEAD";
    if sc != 204 && sc != 205 && sc != 304 && !is_head && st.content_length >= 0 &&
       st.body_received_len != (st.content_length as u64) {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn drain_unblocked_bidi_stream(conn: http3::Connection&, stream_id: u64) -> u64 {
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if http3::qpack_is_stream_blocked(dec_tbl, stream_id) {
        return rfc::H3_ERR_NO_ERROR;
    }
    let s_idx, found = http3::find_stream_idx(conn, stream_id);
    guard found && s_idx >= 0 && s_idx < conn.streams.len else {
        return rfc::H3_ERR_NO_ERROR;
    }
    let st_pre .= conn.streams[s_idx];
    if st_pre.blocked_wire.len > 0 {
        var pending: u8[..4096] = [];
        let _ = pending.try_set(st_pre.blocked_wire[..]);
        let fin_rx = st_pre.fin_received;
        st_pre.blocked_wire.clear();
        let f_err = handle_bidi_stream_frames(conn, s_idx, pending[..], fin_rx);
        guard f_err == rfc::H3_ERR_NO_ERROR else { return f_err; }
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else { return rfc::H3_ERR_NO_ERROR; }
    if conn.streams[s_idx].fin_received && !http3::qpack_is_stream_blocked(dec_tbl, stream_id) {
        return check_bidi_stream_fin_complete(conn, s_idx);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn resume_single_blocked_entry(conn: http3::Connection&, entry: const BlockedStreamEntry&) -> u64 {
    var enc_data: u8[..4096] = [];
    let _ = enc_data.try_set(qpack_blocked_entry_data(entry));
    qpack_free_blocked_buf(entry.data_slot);
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if entry.is_push_promise {
        var pp_fields: http3::HeaderField[..128] = [];
        let q_err = http3::decode_qpack_section(
            dec_tbl,
            enc_data[..],
            pp_fields,
            conn.local_settings.max_field_section_size,
        );
        if q_err != http3::QpackError.None {
            return fail_h3_conn(conn, rfc::H3_ERR_QPACK_DECOMPRESSION_FAILED);
        }
        guard emit_or_queue_qpack_section_ack(conn, entry.stream_id, entry.req_insert_count) else {
            return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        let pp_err = validate_h3_push_promise_fields(conn, pp_fields);
        guard pp_err == rfc::H3_ERR_NO_ERROR else { return pp_err; }
        let dup_err = record_or_verify_promised_push(conn, entry.push_id, pp_fields);
        guard dup_err == rfc::H3_ERR_NO_ERROR else { return dup_err; }
        return drain_unblocked_bidi_stream(conn, entry.stream_id);
    }
    let s_idx, found = http3::find_stream_idx(conn, entry.stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len {
        let h_err = handle_bidi_headers(conn, s_idx, enc_data[..]);
        guard h_err == rfc::H3_ERR_NO_ERROR else { return h_err; }
    }
    return drain_unblocked_bidi_stream(conn, entry.stream_id);
}

fn resume_unblocked_qpack_streams(conn: http3::Connection&) -> u64 {
    for _ in 128 {
        var dec_tbl .= conn.qpack_table;
        if conn.local_qpack_enc_activated {
            dec_tbl .= conn.qpack_dec_table;
        }
        let entry, ok_pop = pop_ready_blocked_qpack_stream(dec_tbl);
        guard ok_pop else {
            return rfc::H3_ERR_NO_ERROR;
        }
        let r_err = resume_single_blocked_entry(conn, entry);
        if r_err == rfc::H3_ERR_MESSAGE_ERROR && conn.strict_stream_errors {
            continue;
        }
        guard r_err == rfc::H3_ERR_NO_ERROR else {
            http3::qpack_release_all_blocked(conn.qpack_table);
            http3::qpack_release_all_blocked(conn.qpack_dec_table);
            return r_err;
        }
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn is_qpack_int_truncated(src: const u8[:], offset: i64, prefix_bits: u8) -> bool {
    guard offset >= 0 && offset < src.len && prefix_bits <= 8 else { return true; }
    let mask:    u64 = ((1 as u64) << prefix_bits) - 1;
    let first_b: u64 = src[offset];
    if (first_b & mask) < mask {
        return false;
    }
    let rem = (src.len - offset) - 1;
    guard rem < 9 else { return false; }
    let start_idx = offset + 1;
    let end_idx = start_idx + rem;
    guard start_idx >= 0 && end_idx <= src.len else { return true; }
    for i in start_idx..end_idx {
        if (src[i] & 0x80) == 0 {
            return false;
        }
    }
    return true;
}

fn is_qpack_str_truncated(src: const u8[:], offset: i64, prefix_bits: u8, max_len: u64) -> i64, bool {
    if is_qpack_int_truncated(src, offset, prefix_bits) {
        return offset, true;
    }
    let slen, next_off, ok = http3::qpack_decode_int(src, offset as u64, prefix_bits);
    guard ok && slen <= max_len else { return offset, false; }
    let end_off = (next_off as i64) + (slen as i64);
    if end_off < 0 || end_off > src.len {
        return offset, true;
    }
    return end_off, false;
}

fn is_qpack_enc_instr_incomplete(cap_bytes: u64, src: const u8[:], offset: i64) -> bool {
    guard offset >= 0 && offset < src.len else { return false; }
    let b = src[offset];
    if (b & 0xE0) == 0x20 {
        return is_qpack_int_truncated(src, offset, 5);
    }
    guard cap_bytes > 0 else { return false; }
    if (b & 0xE0) == 0x00 {
        return is_qpack_int_truncated(src, offset, 5);
    }
    if (b & 0x80) != 0 {
        if is_qpack_int_truncated(src, offset, 6) {
            return true;
        }
        let _, val_off, ok_idx = http3::qpack_decode_int(src, offset as u64, 6);
        guard ok_idx else { return false; }
        let _, trunc_v = is_qpack_str_truncated(src, val_off as i64, 7, 4096);
        return trunc_v;
    }
    if (b & 0xC0) == 0x40 {
        let val_start, trunc_n = is_qpack_str_truncated(src, offset, 5, 256);
        if trunc_n {
            return true;
        }
        guard val_start > offset else { return false; }
        let _, trunc_v = is_qpack_str_truncated(src, val_start, 7, 4096);
        return trunc_v;
    }
    return false;
}

fn is_qpack_dec_instr_incomplete(src: const u8[:], offset: i64) -> bool {
    guard offset >= 0 && offset < src.len else { return false; }
    let b = src[offset];
    let pbits: u8 = if (b & 0x80) != 0 { 7 } else { 6 };
    return is_qpack_int_truncated(src, offset, pbits);
}

// Applies one QPACK encoder stream instruction at `offset` or buffers trailing partial bytes.
//
// Example:
//   buf = [0x3F, 0x01], offset = 0
//   returns: (H3_ERR_NO_ERROR, false), offset = 2
fn step_peer_qpack_enc_instr(conn: http3::Connection&, buf: const u8[:], offset: i64&) -> u64, bool {
    let cur = offset;
    guard cur >= 0 && cur < buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR), true;
    }
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if is_qpack_enc_instr_incomplete(dec_tbl.capacity_bytes, buf, cur) {
        guard conn.qpack_enc_partial_buf.try_set(buf[cur..]) else {
            return fail_h3_conn(conn, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR), true;
        }
        return resume_unblocked_qpack_streams(conn), true;
    }
    let next_off, q_err = http3::qpack_process_encoder_instruction(dec_tbl, buf, cur as u64);
    if q_err != http3::QpackError.None {
        return fail_h3_conn(conn, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR), true;
    }
    offset = next_off as i64;
    return rfc::H3_ERR_NO_ERROR, false;
}

fn process_peer_qpack_enc_bytes(conn: http3::Connection&, incoming: const u8[:]) -> u64 {
    var work_buf: u8[..8448] = [];
    guard prepend_partial_wire(
        conn, conn.qpack_enc_partial_buf, incoming, work_buf, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR,
    ) else {
        return rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR;
    }
    let buf = if work_buf.len > 0 { work_buf[..] } else { incoming };
    var offset = 0;
    for _ in buf.len {
        if offset >= buf.len { break; }
        let err, done = step_peer_qpack_enc_instr(conn, buf, offset);
        if done { return err; }
    }
    let res_err = resume_unblocked_qpack_streams(conn);
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if res_err == rfc::H3_ERR_NO_ERROR && dec_tbl.insert_count > conn.qpack_enc_acked_count {
        let inc = dec_tbl.insert_count - conn.qpack_enc_acked_count;
        if http3::encode_qpack_insert_count_inc(conn.decoder_stream_buf, inc) {
            conn.qpack_enc_acked_count = dec_tbl.insert_count;
        }
    }
    return res_err;
}

fn process_peer_qpack_dec_bytes(conn: http3::Connection&, incoming: const u8[:]) -> u64 {
    var work_buf: u8[..128] = [];
    guard prepend_partial_wire(
        conn, conn.qpack_dec_partial_buf, incoming, work_buf, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR,
    ) else {
        return rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR;
    }
    let buf = if work_buf.len > 0 { work_buf[..] } else { incoming };
    var enc_tbl .= conn.qpack_static_only_tbl;
    if conn.local_qpack_enc_activated {
        enc_tbl .= conn.qpack_table;
    }
    var offset = 0;
    for _ in buf.len {
        if offset >= buf.len { break; }
        guard offset >= 0 && offset < buf.len else {
            return fail_h3_conn(conn, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR);
        }
        if is_qpack_dec_instr_incomplete(buf, offset) {
            guard conn.qpack_dec_partial_buf.try_set(buf[offset..]) else {
                return fail_h3_conn(conn, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR);
            }
            return rfc::H3_ERR_NO_ERROR;
        }
        let next_off, q_err = http3::qpack_process_decoder_instruction(enc_tbl, buf, offset as u64);
        if q_err != http3::QpackError.None {
            return fail_h3_conn(conn, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR);
        }
        offset = next_off as i64;
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn process_peer_qpack_stream(
    conn:         http3::Connection&,
    stream_id:    u64,
    data:         const u8[:],
    start_offset: i64,
) -> u64 {
    guard start_offset >= 0 && start_offset <= data.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    let incoming = data[start_offset..];
    if stream_id == conn.peer_qpack_enc_stream_id {
        return process_peer_qpack_enc_bytes(conn, incoming);
    }
    if stream_id == conn.peer_qpack_dec_stream_id {
        return process_peer_qpack_dec_bytes(conn, incoming);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn resolve_push_uni_header(
    conn:      http3::Connection&,
    stream_id: u64,
    head:      const u8[:],
    old_len:   i64,
    take:      i64,
    off1:      i64,
    fin:       bool,
) -> i64, bool, u64 {
    guard off1 >= 0 && off1 <= head.len && old_len >= 0 && take >= 0 else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if head.len == off1 {
        return save_pending_uni_or_fail(conn, stream_id, head, fin);
    }
    let id_need = h3_varint_wire_len(head[off1]);
    guard id_need > 0 && id_need <= 8 && off1 <= 16 - id_need else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let header_len = off1 + id_need;
    if head.len < header_len {
        return save_pending_uni_or_fail(conn, stream_id, head, fin);
    }
    let push_id, next_off, ok = rfc::decode_varint(head, off1 as u64);
    let consumed_new = header_len - old_len;
    guard ok && (next_off as i64) == header_len &&
        consumed_new >= 0 && consumed_new <= take else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let p_idx = find_pending_uni_header(conn, stream_id);
    if p_idx >= 0 {
        drop_pending_uni_header(conn, p_idx);
    }
    let err = open_push_stream_with_id(conn, stream_id, push_id);
    guard err == rfc::H3_ERR_NO_ERROR else { return 0, false, err; }
    return consumed_new, true, rfc::H3_ERR_NO_ERROR;
}

fn register_peer_uni_stream_type(
    conn:      http3::Connection&,
    stream_id: u64,
    stype:     u64,
) -> u64 {
    if stype == rfc::H3_STREAM_CONTROL {
        if conn.peer_control_opened {
            return fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
        }
        conn.peer_control_opened = true;
        conn.peer_control_stream_id = stream_id;
        return rfc::H3_ERR_NO_ERROR;
    }
    if stype == rfc::H3_STREAM_QPACK_ENCODER {
        if conn.peer_qpack_enc_opened {
            return fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
        }
        conn.peer_qpack_enc_opened = true;
        conn.peer_qpack_enc_stream_id = stream_id;
        return rfc::H3_ERR_NO_ERROR;
    }
    if stype == rfc::H3_STREAM_QPACK_DECODER {
        if conn.peer_qpack_dec_opened {
            return fail_h3_conn(conn, rfc::H3_ERR_STREAM_CREATION);
        }
        conn.peer_qpack_dec_opened = true;
        conn.peer_qpack_dec_stream_id = stream_id;
        return rfc::H3_ERR_NO_ERROR;
    }
    // RFC 9114 Section 6.2: Unknown/GREASE uni stream types are ignored, never a connection error.
    guard conn.ignored_uni_streams.try_push(stream_id) else {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn load_pending_uni_head(
    conn:      const http3::Connection&,
    stream_id: u64,
    data:      const u8[:],
    old_len:   i64&,
    take:      i64&,
    head:      u8[16]&,
) -> bool {
    old_len = 0;
    take = 0;
    for &p in conn.pending_uni_headers {
        if p.stream_id == stream_id {
            old_len = p.buf.len;
            guard old_len >= 0 && old_len <= 16 else { return false; }
            core::copy_bytes_fast(head[..], 0, p.buf[..]);
            break;
        }
    }
    let old_n = old_len;
    guard old_n >= 0 && old_n <= 16 else { return false; }
    let take_n = min(16 - old_n, data.len);
    take = take_n;
    guard take_n >= 0 && take_n <= data.len && old_n + take_n <= 16 else { return false; }
    core::copy_bytes_fast(head[..], old_n, data[..take_n]);
    return true;
}

// Defense(h3-split-uni-header): Buffers an incomplete unidirectional stream type or push ID
// varint across QUIC chunks per RFC 9114 §6.2 and §6.2.2; removing rejects valid split headers.
fn resolve_peer_uni_header(
    conn:      http3::Connection&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool, u64 {
    let p_idx = find_pending_uni_header(conn, stream_id);
    var old_len:  i64    = 0;
    var take:     i64    = 0;
    var head_buf: u8[16] = [0; 16];
    guard load_pending_uni_head(conn, stream_id, data, old_len, take, head_buf) else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let head_len = old_len + take;
    guard head_len > 0 && head_len <= 16 else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let head = head_buf[..head_len];
    let type_need = h3_varint_wire_len(head[0]);
    if head.len < type_need {
        return save_pending_uni_or_fail(conn, stream_id, head, fin);
    }
    let stype, off1_u, ok = rfc::decode_varint(head, 0);
    let off1 = off1_u as i64;
    guard ok && off1 > 0 && off1 <= head.len else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if stype == rfc::H3_STREAM_PUSH {
        return resolve_push_uni_header(conn, stream_id, head, old_len, take, off1, fin);
    }
    let consumed_new = off1 - old_len;
    guard consumed_new >= 0 && consumed_new <= take else {
        return 0, false, fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if p_idx >= 0 {
        drop_pending_uni_header(conn, p_idx);
    }
    let reg_err = register_peer_uni_stream_type(conn, stream_id, stype);
    guard reg_err == rfc::H3_ERR_NO_ERROR else { return 0, false, reg_err; }
    return consumed_new, true, rfc::H3_ERR_NO_ERROR;
}

fn is_critical_uni_stream(conn: const http3::Connection&, stream_id: u64) -> bool {
    if conn.peer_control_opened && stream_id == conn.peer_control_stream_id {
        return true;
    }
    if conn.peer_qpack_enc_opened && stream_id == conn.peer_qpack_enc_stream_id {
        return true;
    }
    if conn.peer_qpack_dec_opened && stream_id == conn.peer_qpack_dec_stream_id {
        return true;
    }
    return false;
}

fn consume_ignored_uni_stream(conn: http3::Connection&, stream_id: u64, fin: bool) -> bool {
    return swap_remove_u64_entry(conn.ignored_uni_streams, stream_id, fin);
}

fn process_push_stream_with_fin(
    conn:      http3::Connection&,
    stream_id: u64,
    data:      const u8[:],
    offset:    i64,
    fin:       bool,
) -> u64 {
    let p_err = process_peer_push_stream(conn, stream_id, data, offset, fin);
    if fin {
        remove_push_uni_stream(conn, stream_id);
    }
    return p_err;
}

fn finalize_peer_uni_fin(conn: http3::Connection&, stream_id: u64, fin: bool) -> u64 {
    if !fin { return rfc::H3_ERR_NO_ERROR; }
    if is_critical_uni_stream(conn, stream_id) {
        return fail_h3_conn(conn, rfc::H3_ERR_CLOSED_CRITICAL_STREAM);
    }
    let _ = consume_ignored_uni_stream(conn, stream_id, true);
    return rfc::H3_ERR_NO_ERROR;
}

fn resolve_new_peer_uni_stream(
    conn:      http3::Connection&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool, u64 {
    if is_critical_uni_stream(conn, stream_id) {
        return 0, true, rfc::H3_ERR_NO_ERROR;
    }
    let has_pending = find_pending_uni_header(conn, stream_id) >= 0;
    if data.len == 0 && !has_pending {
        return 0, false, rfc::H3_ERR_NO_ERROR;
    }
    return resolve_peer_uni_header(conn, stream_id, data, fin);
}

fn handle_uni_stream_data(
    conn:      http3::Connection&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> u64 {
    guard data.len > 0 || fin else { return rfc::H3_ERR_NO_ERROR; }
    if consume_ignored_uni_stream(conn, stream_id, fin) {
        return rfc::H3_ERR_NO_ERROR;
    }
    if is_push_uni_stream(conn, stream_id) {
        return process_push_stream_with_fin(conn, stream_id, data, 0, fin);
    }

    let offset, resolved, hdr_err = resolve_new_peer_uni_stream(conn, stream_id, data, fin);
    guard hdr_err == rfc::H3_ERR_NO_ERROR else { return hdr_err; }
    if !resolved { return rfc::H3_ERR_NO_ERROR; }

    let fin_err = finalize_peer_uni_fin(conn, stream_id, fin);
    guard fin_err == rfc::H3_ERR_NO_ERROR else { return fin_err; }

    if is_push_uni_stream(conn, stream_id) {
        return process_push_stream_with_fin(conn, stream_id, data, offset, fin);
    }
    if stream_id == conn.peer_control_stream_id && offset < data.len {
        return process_peer_control_stream(conn, data, offset);
    }
    if (stream_id == conn.peer_qpack_enc_stream_id || stream_id == conn.peer_qpack_dec_stream_id) &&
       offset < data.len {
        return process_peer_qpack_stream(conn, stream_id, data, offset);
    }
    return rfc::H3_ERR_NO_ERROR;
}
