// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/2 edge frame ingress handlers and preface/partial-frame reassembly.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_http2;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.math;
import core.io.nest;
import core.io.molt;
import core.time.duration;
import core.time.sim;
import core.time.token_bucket;
import core.crypto.ct;
import core.ufcs_base;
import rfc.h2;
import http.headers;
import .internal;
import .framing;
import .hpack;
import .connection;
import .server_session;
import .edge_session_state;
import .edge_session_frames;
import .edge_session_outbound;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Frame Ingress Handlers (RFC 9113 Section 6) -------------------------

fn apply_single_edge_setting(slot: H2EdgeSlot&, param_id: u16, val: u32) -> u32 {
    let st_err = validate_settings_parameter(param_id, val, false);
    guard st_err == rfc::H2_ERR_NO_ERROR else { return st_err; }

    if param_id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let cap = min(val as u64, slot.hpack_enc.max_allowed_size);
        if !slot.hpack_enc_pending_size_update || cap < slot.hpack_enc_pending_min_size {
            slot.hpack_enc_pending_min_size = cap;
        }
        slot.hpack_enc.current_max_size = cap;
        evict_until(slot.hpack_enc, cap);
        slot.hpack_enc_pending_size_update = true;
        return rfc::H2_ERR_NO_ERROR;
    }
    if param_id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        slot.peer_max_concurrent_streams = val;
        return rfc::H2_ERR_NO_ERROR;
    }
    if param_id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        return apply_peer_initial_window_size_delta(slot.conn, val);
    }
    if param_id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        slot.conn.peer_max_frame_size = val;
        return rfc::H2_ERR_NO_ERROR;
    }
    if param_id == rfc::H2_SETTING_MAX_HEADER_LIST_SIZE {
        slot.has_peer_max_header_list_size = true;
        slot.peer_max_header_list_size = val;
        return rfc::H2_ERR_NO_ERROR;
    }
    if param_id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES {
        let no_prio = (val == 1);
        if slot.conn.peer_no_rfc7540_set && no_prio != slot.conn.no_rfc7540_priorities {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
        slot.conn.no_rfc7540_priorities = no_prio;
        slot.conn.peer_no_rfc7540_set = true;
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn apply_local_initial_window_size(conn: Connection&, new_win: i64) {
    let delta = new_win - conn.local_initial_window_size;
    conn.local_initial_window_size = new_win;
    if delta == 0 { return; }
    let sat_bound = if delta > 0 { goose_core::I64_MAX - delta } else { goose_core::I64_MIN - delta };
    for &st in conn.streams {
        if st.active && (st.state == StreamState.Open || st.state == StreamState.HalfClosedLocal) {
            if delta > 0 {
                st.recv_window = if st.recv_window > sat_bound { goose_core::I64_MAX } else { st.recv_window + delta };
            } else {
                st.recv_window = if st.recv_window < sat_bound { goose_core::I64_MIN } else { st.recv_window + delta };
            }
        }
    }
}

fn apply_acked_edge_settings(slot: H2EdgeSlot&) {
    guard slot.pending_settings.len > 0 else { return; }
    let entry = slot.pending_settings[0];
    let n = slot.pending_settings.len;
    for i in 1..n {
        let w = i - 1;
        guard w >= 0 && i < slot.pending_settings.len else { break; }
        slot.pending_settings[w] = slot.pending_settings[i];
    }
    slot.pending_settings.resize(n - 1);
    if entry.has_max_concurrent {
        slot.conn.max_concurrent_streams = entry.max_concurrent;
    }
    if entry.has_max_frame_size {
        slot.conn.local_max_frame_size = entry.max_frame_size;
    }
    if entry.has_max_header_list_size {
        slot.conn.max_header_list_size = entry.max_header_list_size;
    }
    if entry.has_initial_window {
        apply_local_initial_window_size(slot.conn, entry.initial_window);
    }
    if entry.has_header_table_size {
        slot.conn.hpack_dec.max_allowed_size = min(entry.header_table_size, HPACK_MAX_ARENA_BYTES);
    }
    if entry.has_enable_connect {
        slot.conn.enable_connect_protocol = entry.enable_connect;
    }
    if entry.has_no_rfc7540_prio {
        slot.conn.no_rfc7540_priorities = entry.no_rfc7540_prio;
    }
}

fn ingest_edge_settings_frame(slot: H2EdgeSlot&, hdr: const FrameHeader&, payload: const u8[:]) -> bool {
    if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
        apply_acked_edge_settings(slot);
        return true;
    }
    let plen = payload.len;
    var i: i64 = 0;
    while i <= plen - 6 {
        let param_id = goose_core::read_be_u16(payload, i);
        let val = goose_core::read_be_u32(payload, i + 2);
        let err = apply_single_edge_setting(slot, param_id, val);
        if err != rfc::H2_ERR_NO_ERROR {
            return fail_edge_connection(slot, err);
        }
        i += 6;
    }
    slot.conn.peer_no_rfc7540_set = true;
    // RFC 9113 Section 6.5.3: Settings Synchronization - Acknowledge peer SETTINGS with an empty ACK frame.
    guard append_edge_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_ACK, 0, "") else {
        return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    slot.queued_control_acks = goose_core::add_sat_u32(slot.queued_control_acks, 1);
    return true;
}

fn ingest_edge_window_update(slot: H2EdgeSlot&, hdr: const FrameHeader&, payload: const u8[:]) -> bool {
    let inc = goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF;
    let wu_err = apply_window_update(slot.conn, hdr.stream_id, inc);
    guard wu_err != rfc::H2_ERR_NO_ERROR else { return true; }

    // RFC 9113 Section 6.9: WINDOW_UPDATE - Stream window overflow sends RST_STREAM; connection or idle errors send GOAWAY.
    if hdr.stream_id == 0 || is_conn_error_on_window_update(slot.conn, hdr.stream_id) {
        return fail_edge_connection(slot, wu_err);
    }
    return reject_edge_stream(slot, hdr.stream_id, wu_err);
}

inline fn calc_edge_replenish_threshold(init_win: i64) -> i64 {
    let min_repl: i64 = if init_win >= 262144 { 32768 } else { H2_EDGE_MIN_REPLENISH };
    return max(1, min(min_repl, init_win >> 1));
}

fn flush_edge_conn_recv_window(slot: H2EdgeSlot&) {
    let thresh = calc_edge_replenish_threshold(slot.conn.local_initial_window_size);
    let max_win: i64 = rfc::H2_MAX_WINDOW_SIZE;
    guard slot.conn.unclaimed_recv_window >= thresh else { return; }
    let upd_i64 = min(slot.conn.unclaimed_recv_window, max_win);
    if upd_i64 > 0 && emit_edge_window_update(slot, 0, upd_i64 as u32) {
        slot.conn.conn_recv_window = goose_core::add_sat_i64(slot.conn.conn_recv_window, upd_i64);
        slot.conn.unclaimed_recv_window = goose_core::sub_sat_i64(slot.conn.unclaimed_recv_window, upd_i64);
    }
}

fn flush_edge_stream_recv_window(slot: H2EdgeSlot&, stream_id: u32) {
    let thresh = calc_edge_replenish_threshold(slot.conn.local_initial_window_size);
    let max_win: i64 = rfc::H2_MAX_WINDOW_SIZE;
    let lim = min(slot.conn.streams.len, 128);
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < lim else { return; }
    guard slot.stream_unclaimed_id[s_idx] == stream_id else { return; }
    let st_state = slot.conn.streams[s_idx].state;
    guard st_state == StreamState.Open || st_state == StreamState.HalfClosedLocal else { return; }
    let next_u = slot.stream_unclaimed_rx[s_idx];
    guard next_u >= thresh else { return; }
    let s_upd = min(next_u, max_win);
    if s_upd > 0 && emit_edge_window_update(slot, stream_id, s_upd as u32) {
        guard s_idx >= 0 && s_idx < slot.conn.streams.len && s_idx < slot.stream_unclaimed_rx.len else {
            return;
        }
        let st .= slot.conn.streams[s_idx];
        st.recv_window = goose_core::add_sat_i64(st.recv_window, s_upd);
        slot.stream_unclaimed_rx[s_idx] = goose_core::sub_sat_i64(next_u, s_upd);
    }
}

fn flush_deferred_edge_recv_windows(slot: H2EdgeSlot&) {
    flush_edge_conn_recv_window(slot);
    let lim = min(slot.conn.streams.len, slot.stream_unclaimed_rx.len);
    for s_idx in lim {
        guard s_idx >= 0 && s_idx < slot.conn.streams.len &&
              s_idx < slot.stream_unclaimed_rx.len && s_idx < slot.stream_unclaimed_id.len else {
            break;
        }
        if slot.conn.streams[s_idx].active && slot.stream_unclaimed_rx[s_idx] > 0 {
            flush_edge_stream_recv_window(slot, slot.stream_unclaimed_id[s_idx]);
        }
    }
}

fn replenish_edge_conn_recv_window(slot: H2EdgeSlot&, consumed_len: u32) {
    guard consumed_len > 0 else { return; }
    slot.conn.unclaimed_recv_window = goose_core::add_sat_i64(slot.conn.unclaimed_recv_window, consumed_len);
    guard slot.pending_data_bytes <= H2_EDGE_MAX_UNPOLLED_REPLENISH_BYTES else { return; }
    flush_edge_conn_recv_window(slot);
}

fn replenish_edge_recv_windows(slot: H2EdgeSlot&, hdr: const FrameHeader&) {
    replenish_edge_conn_recv_window(slot, hdr.length);

    guard (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 else { return; }
    let lim = min(slot.conn.streams.len, 128);
    let s_idx, found = find_stream_idx(slot.conn, hdr.stream_id);
    guard found && s_idx >= 0 && s_idx < lim else { return; }
    if slot.stream_unclaimed_id[s_idx] != hdr.stream_id {
        slot.stream_unclaimed_id[s_idx] = hdr.stream_id;
        slot.stream_unclaimed_rx[s_idx] = 0;
    }
    slot.stream_unclaimed_rx[s_idx] = goose_core::add_sat_i64(slot.stream_unclaimed_rx[s_idx], hdr.length);
    guard slot.pending_data_bytes <= H2_EDGE_MAX_UNPOLLED_REPLENISH_BYTES else { return; }
    flush_edge_stream_recv_window(slot, hdr.stream_id);
}

fn ingest_edge_data_frame(slot: H2EdgeSlot&, hdr: const FrameHeader&, payload: const u8[:]) -> bool {
    let data_bytes, pad_err = extract_padded_frame_payload(hdr, payload);
    if pad_err != rfc::H2_ERR_NO_ERROR {
        return fail_edge_connection(slot, pad_err);
    }
    if (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 && (data_bytes.len as u32) < h2_internal::H2_TINY_DATA_THRESHOLD {
        guard core::token_bucket_consume(slot.conn.tiny_data_limiter, current_edge_ms()) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
    }

    let is_odd = (hdr.stream_id & 1) == 1;
    let _, was_open = find_stream_idx(slot.conn, hdr.stream_id);
    let d_err = on_data_frame_received(slot.conn, hdr, data_bytes.len as u32);
    if d_err != rfc::H2_ERR_NO_ERROR {
        if slot.conn.conn_recv_window < 0 || !is_odd || (!was_open && d_err != rfc::H2_ERR_STREAM_CLOSED) {
            return fail_edge_connection(slot, d_err);
        }
        replenish_edge_conn_recv_window(slot, hdr.length);
        return reject_edge_stream(slot, hdr.stream_id, d_err);
    }

    if data_bytes.len > 0 {
        guard enqueue_edge_request_data(slot, hdr.stream_id, data_bytes) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
    }
    if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
        let no_hdr = core::NestHandle { .. };
        guard enqueue_edge_event(
            slot, H2EdgeEventKind.RequestEnd, hdr.stream_id, no_hdr, "", true, 0,
        ) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
    }
    replenish_edge_recv_windows(slot, hdr);
    return true;
}

fn ingest_edge_goaway_frame(slot: H2EdgeSlot&, payload: const u8[:]) -> bool {
    let last_sid = goose_core::read_be_u32(payload, 0);
    let err_code = goose_core::read_be_u32(payload, 4);
    let g_err = apply_goaway(slot.conn, last_sid, err_code);
    if g_err != rfc::H2_ERR_NO_ERROR {
        return fail_edge_connection(slot, g_err);
    }
    let no_hdr = core::NestHandle { .. };
    guard enqueue_edge_event(
        slot, H2EdgeEventKind.GoAway, last_sid & 0x7FFFFFFF, no_hdr, "", false, err_code,
    ) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

fn finish_refused_hpack_sync(slot: H2EdgeSlot&, stream_id: u32) -> bool {
    var tmp_pseudo = PseudoHeaders { .. };
    var tmp_hdrs = http::HeaderMap { .. };
    var tmp_arena = http::OverflowArena { .. };
    defer {
        http::reset_overflow_arena(tmp_arena);
        core::secure_zeroize_slice(tmp_hdrs.raw_buf[..]);
    };
    let acc_idx = core::nest_lookup(g_h2_edge_hdr_accums[..], slot.header_accum_h);
    var src_bytes: const u8[:] = "";
    if acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len {
        let acc .= g_h2_edge_hdr_accums[acc_idx].value;
        let alen = acc.buf.len;
        if alen >= 0 && alen <= acc.buf.cap {
            src_bytes = acc.buf[..alen];
        }
    }
    let dec_err = decode_hpack_to_map_spill(
        slot.conn.hpack_dec,
        src_bytes,
        tmp_pseudo,
        tmp_hdrs,
        tmp_arena,
        slot.conn.max_header_list_size,
        false,
    );
    let reject_code = slot.refused_reject_code;
    release_edge_hdr_accum(slot);
    slot.refused_cont_stream_id = 0;
    slot.refused_cont_frames_cnt = 0;
    slot.refused_reject_code = rfc::H2_ERR_REFUSED_STREAM;
    if dec_err == rfc::H2_ERR_COMPRESSION_ERROR || dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
        return fail_edge_connection(slot, dec_err);
    }
    return reject_edge_stream(slot, stream_id, reject_code);
}

fn step_refused_continuation(
    slot:    H2EdgeSlot&,
    hdr:     const FrameHeader&,
    payload: const u8[:],
    now_ms:  u64,
) -> bool {
    if hdr.length > slot.conn.local_max_frame_size {
        return fail_edge_connection(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    if hdr.frame_type != rfc::H2_FRAME_CONTINUATION || hdr.stream_id != slot.refused_cont_stream_id {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if hdr.length == 0 && (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if goose_core::sub_sat_u64(now_ms, slot.refused_cont_start_ms) > slot.conn.max_header_block_duration_ms {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let acc_idx = ensure_edge_hdr_accum(slot);
    guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let acc .= g_h2_edge_hdr_accums[acc_idx].value.buf;
    let next_cnt = goose_core::add_sat_u32(slot.refused_cont_frames_cnt, 1);
    let max_hdr: i64 = slot.conn.max_header_list_size;
    let next_sz = goose_core::add_sat_i64(acc.len, hdr.length);
    if next_cnt > MAX_CONT_FRAMES_LIMIT || next_sz > max_hdr {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    guard acc.try_append(payload) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    slot.refused_cont_frames_cnt = next_cnt;
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return finish_refused_hpack_sync(slot, hdr.stream_id);
    }
    return true;
}

fn start_refused_headers_stream(
    slot:        H2EdgeSlot&,
    hdr:         const FrameHeader&,
    payload:     const u8[:],
    now_ms:      u64,
    reject_code: u32,
) -> bool {
    slot.refused_reject_code = reject_code;
    if !(slot.conn.goaway_received || slot.conn.goaway_sent) &&
       (hdr.stream_id & 1) == 1 && hdr.stream_id > slot.conn.last_peer_stream_id {
        slot.conn.last_peer_stream_id = hdr.stream_id;
    }
    let frag, ext_err = extract_headers_frame_payload(hdr, payload, slot.conn.no_rfc7540_priorities);
    guard ext_err == rfc::H2_ERR_NO_ERROR else {
        return fail_edge_connection(slot, ext_err);
    }
    let acc_idx = ensure_edge_hdr_accum(slot);
    guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let acc .= g_h2_edge_hdr_accums[acc_idx].value.buf;
    acc.clear();
    guard acc.try_append(frag) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return finish_refused_hpack_sync(slot, hdr.stream_id);
    }
    slot.refused_cont_stream_id = hdr.stream_id;
    slot.refused_cont_frames_cnt = 0;
    slot.refused_cont_start_ms = now_ms;
    return true;
}

inline fn is_stream_scoped_edge_headers_error(
    slot: const H2EdgeSlot&,
    hdr:  const FrameHeader&,
    err:  u32,
) -> bool {
    guard err == rfc::H2_ERR_REFUSED_STREAM || err == rfc::H2_ERR_STREAM_CLOSED ||
        err == rfc::H2_ERR_PROTOCOL_ERROR else {
        return false;
    }
    guard hdr.stream_id != 0 && (hdr.stream_id & 1) == 1 &&
        hdr.length <= slot.conn.local_max_frame_size else {
        return false;
    }
    return hdr.length != 0 || (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0;
}

// RFC 9113 Section 5.1 & 5.1.1: Distinguishes HalfClosedRemote / RST_STREAM-closed streams
// (stream-scoped RST_STREAM) from implicitly-closed or END_STREAM-closed streams (connection GOAWAY).
fn check_closed_edge_headers_stream(slot: H2EdgeSlot&, stream_id: u32) -> bool, u32 {
    let open_idx, open_found = find_stream_idx(slot.conn, stream_id);
    if open_found && open_idx >= 0 && open_idx < slot.conn.streams.len &&
       slot.conn.streams[open_idx].state == StreamState.HalfClosedRemote {
        return true, rfc::H2_ERR_NO_ERROR;
    }
    let c_idx, c_closed = find_closed_stream_idx(slot.conn, stream_id);
    if !c_closed || c_idx < 0 || c_idx >= slot.conn.streams.len {
        return false, rfc::H2_ERR_PROTOCOL_ERROR;
    }
    if !slot.conn.streams[c_idx].closed_by_rst {
        return false, rfc::H2_ERR_STREAM_CLOSED;
    }
    return true, rfc::H2_ERR_NO_ERROR;
}

fn handle_edge_ingress_error(
    slot:    H2EdgeSlot&,
    hdr:     const FrameHeader&,
    payload: const u8[:],
    ing_err: u32,
    now_ms:  u64,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY && hdr.stream_id != 0 &&
       ing_err == rfc::H2_ERR_FRAME_SIZE_ERROR && slot.conn.continuation_stream_id == 0 {
        return reject_edge_stream(slot, hdr.stream_id, ing_err);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS &&
       is_stream_scoped_edge_headers_error(slot, hdr, ing_err) &&
       slot.conn.continuation_stream_id == 0 {
        if ing_err == rfc::H2_ERR_STREAM_CLOSED {
            let allow_stream_err, fatal_err = check_closed_edge_headers_stream(slot, hdr.stream_id);
            guard allow_stream_err else {
                return fail_edge_connection(slot, fatal_err);
            }
        }
        return start_refused_headers_stream(slot, hdr, payload, now_ms, ing_err);
    }
    return fail_edge_connection(slot, ing_err);
}

fn ingest_edge_priority_frame(slot: H2EdgeSlot&, hdr: const FrameHeader&, payload: const u8[:]) -> bool {
    guard payload.len == 5 else {
        return reject_edge_stream(slot, hdr.stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let dep_raw = goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF;
    if !slot.conn.no_rfc7540_priorities && dep_raw == hdr.stream_id {
        return reject_edge_stream(slot, hdr.stream_id, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    return true;
}

fn ingest_edge_priority_update_frame(slot: H2EdgeSlot&, payload: const u8[:], now_ms: u64 = 0) -> bool {
    let eff_ms = if now_ms > 0 { now_ms } else { current_edge_ms() };
    guard core::token_bucket_consume(slot.conn.priority_update_limiter, eff_ms) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let psid, prio, pu_err = parse_priority_update_payload(payload, true);
    if pu_err == rfc::H2_ERR_FRAME_SIZE_ERROR || psid == 0 {
        let err_code = if pu_err == rfc::H2_ERR_FRAME_SIZE_ERROR {
            pu_err
        } else {
            rfc::H2_ERR_PROTOCOL_ERROR
        };
        return fail_edge_connection(slot, err_code);
    }
    if pu_err == rfc::H2_ERR_NO_ERROR {
        let ap_err = apply_priority_update(slot.conn, psid, prio);
        if ap_err != rfc::H2_ERR_NO_ERROR {
            return fail_edge_connection(slot, ap_err);
        }
    }
    return true;
}

fn ingest_edge_ping_frame(slot: H2EdgeSlot&, hdr: const FrameHeader&, payload: const u8[:]) -> bool {
    guard payload.len == 8 else {
        return fail_edge_connection(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
        guard append_edge_frame(slot, rfc::H2_FRAME_PING, rfc::H2_FLAG_ACK, 0, payload) else {
            return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        slot.queued_control_acks = goose_core::add_sat_u32(slot.queued_control_acks, 1);
        return true;
    }
    guard slot.conn.shutdown_notice_sent && !slot.conn.goaway_sent else { return true; }
    let ack_opaque = goose_core::read_be_u64(payload, 0);
    guard ack_opaque == slot.conn.shutdown_ping_opaque else { return true; }
    guard emit_edge_goaway(slot, slot.shutdown_error_code) else {
        return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    return true;
}

fn dispatch_edge_control_frame(
    slot:    H2EdgeSlot&,
    hdr:     const FrameHeader&,
    payload: const u8[:],
    now_ms:  u64 = 0,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS { return ingest_edge_settings_frame(slot, hdr, payload); }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE { return ingest_edge_window_update(slot, hdr, payload); }
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY { return ingest_edge_priority_frame(slot, hdr, payload); }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY { return ingest_edge_goaway_frame(slot, payload); }
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY_UPDATE {
        return ingest_edge_priority_update_frame(slot, payload, now_ms);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        return ingest_edge_ping_frame(slot, hdr, payload);
    }
    return true;
}

fn prepare_edge_stream_frame_ctx(slot: H2EdgeSlot&, hdr: const FrameHeader&) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        let rst_idx, rst_found = find_stream_idx(slot.conn, hdr.stream_id);
        if rst_found {
            clear_stream_tx_queue(slot, rst_idx);
        }
        return false;
    }
    guard hdr.frame_type == rfc::H2_FRAME_HEADERS else { return false; }
    let ex_idx, ex_found = find_stream_idx(slot.conn, hdr.stream_id);
    return ex_found && ex_idx >= 0 && ex_idx < slot.conn.streams.len &&
        slot.conn.streams[ex_idx].headers_received;
}

inline fn clear_closed_bitmap_tx_queues(slot: H2EdgeSlot&, closed_mask: u64, base_idx: i32) {
    var m = closed_mask;
    while m != 0 {
        let bit = ctz(m) as i32;
        let s_idx = base_idx + bit;
        guard s_idx >= 0 && s_idx < 128 else { break; }
        if slot.stream_tx_fifo[s_idx].head >= 0 || slot.stream_tx_end[s_idx] {
            clear_stream_tx_queue(slot, s_idx);
        }
        m &= m - 1;
    }
}

// Defense(h2-tx-cleanup-o1): Skips scanning all 128 stream TX queues when no stream closed during
// the frame; visits only newly cleared bits of active_stream_bitmap via ctz.
inline fn cleanup_inactive_stream_tx_queues(slot: H2EdgeSlot&, prev_b0: u64, prev_b1: u64) {
    let closed0 = prev_b0 & (~slot.conn.active_stream_bitmap[0]);
    let closed1 = prev_b1 & (~slot.conn.active_stream_bitmap[1]);
    guard (closed0 | closed1) != 0 && slot.queued_tx_bytes > 0 else { return; }
    if closed0 != 0 {
        clear_closed_bitmap_tx_queues(slot, closed0, 0);
    }
    if closed1 != 0 {
        clear_closed_bitmap_tx_queues(slot, closed1, 64);
    }
}

fn dispatch_edge_frame(slot: H2EdgeSlot&, raw_frame: const u8[:], now_ms: u64) -> bool {
    let prev_b0 = slot.conn.active_stream_bitmap[0];
    let prev_b1 = slot.conn.active_stream_bitmap[1];
    defer cleanup_inactive_stream_tx_queues(slot, prev_b0, prev_b1);
    guard raw_frame.len >= rfc::H2_FRAME_HEADER_LEN else {
        return fail_edge_connection(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let hdr, hdr_err = parse_frame_header(raw_frame[..rfc::H2_FRAME_HEADER_LEN], slot.conn.local_max_frame_size);
    if hdr_err != rfc::H2_ERR_NO_ERROR {
        return fail_edge_connection(slot, hdr_err);
    }
    let payload = raw_frame[rfc::H2_FRAME_HEADER_LEN..];

    // RFC 9113 Section 3.4: HTTP/2 Connection Preface - First peer frame MUST be non-ACK SETTINGS on stream 0.
    if !slot.first_settings_received {
        guard hdr.frame_type == rfc::H2_FRAME_SETTINGS
            && (hdr.flags & rfc::H2_FLAG_ACK) == 0
            && hdr.stream_id == 0 else {
            return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        slot.first_settings_received = true;
    }

    if slot.refused_cont_stream_id != 0 {
        return step_refused_continuation(slot, hdr, payload, now_ms);
    }

    let is_trailer_hdr = prepare_edge_stream_frame_ctx(slot, hdr);

    let ing_err = on_ingress_frame_header(slot.conn, hdr, now_ms);
    if ing_err != rfc::H2_ERR_NO_ERROR {
        return handle_edge_ingress_error(slot, hdr, payload, ing_err, now_ms);
    }

    if hdr.frame_type == rfc::H2_FRAME_DATA { return ingest_edge_data_frame(slot, hdr, payload); }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS || hdr.frame_type == rfc::H2_FRAME_CONTINUATION {
        return ingest_edge_headers_or_continuation(slot, hdr, payload, is_trailer_hdr);
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        let no_hdr = core::NestHandle { .. };
        guard enqueue_edge_event(
            slot, H2EdgeEventKind.StreamReset, hdr.stream_id, no_hdr, "", false, goose_core::read_be_u32(payload, 0),
        ) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
        return true;
    }
    return dispatch_edge_control_frame(slot, hdr, payload, now_ms);
}

// ---- Preface & Partial-Frame Reassembly Cursors ------------------------

// Incrementally matches and consumes the 24-byte client connection preface (RFC 9113 Section 3.4).
//
// Example:
//   chunk = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", pos = 0
//   returns: true, pos = 24, slot.preface_done = true
fn consume_edge_preface(slot: H2EdgeSlot&, chunk: const u8[:], pos: i64&) -> bool {
    let prefix_idx = edge_wire_in_len(slot);
    let pref_len = rfc::H2_CLIENT_PREFACE.len;
    let start_pos = pos;
    guard start_pos >= 0 && start_pos <= chunk.len && prefix_idx >= 0 && prefix_idx <= pref_len else {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let need = min(pref_len - prefix_idx, chunk.len - start_pos);
    let end_pos = min(max(start_pos + need, start_pos), chunk.len);
    let end_pref = min(max(prefix_idx + need, prefix_idx), pref_len);
    guard end_pos >= start_pos && end_pos <= chunk.len &&
          end_pref >= prefix_idx && end_pref <= pref_len else {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let frag = chunk[start_pos..end_pos];
    guard frag == rfc::H2_CLIENT_PREFACE[prefix_idx..end_pref] else {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    pos = end_pos;
    if end_pref == pref_len {
        slot.preface_done = true;
        release_edge_wire_in(slot);
        return true;
    }
    let wi_idx = ensure_edge_wire_in(slot);
    guard wi_idx >= 0 && wi_idx < g_h2_edge_wire_ins.len &&
          g_h2_edge_wire_ins[wi_idx].value.buf.try_append(frag) else {
        return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    return true;
}

// Appends up to `target_len - wire_in.len` bytes from `chunk[pos..]` into the lazy `wire_in` slab.
//
// Example:
//   chunk = frame bytes, pos = 0, target_len = 9
//   returns: reached_target, ok = true, pos advances by copied bytes
fn pull_into_wire_in(
    slot:       H2EdgeSlot&,
    chunk:      const u8[:],
    pos:        i64&,
    target_len: i64,
) -> bool, bool {
    let wi_idx = ensure_edge_wire_in(slot);
    guard wi_idx >= 0 && wi_idx < g_h2_edge_wire_ins.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let win .= g_h2_edge_wire_ins[wi_idx].value.buf;
    guard win.len < target_len else { return true, true; }
    let start_pos = pos;
    guard start_pos >= 0 && start_pos <= chunk.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let take = min(target_len - win.len, chunk.len - start_pos);
    let end_pos = min(max(start_pos + take, start_pos), chunk.len);
    guard end_pos >= start_pos && end_pos <= chunk.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    guard win.try_append(chunk[start_pos..end_pos]) else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    pos = end_pos;
    return win.len >= target_len, true;
}

// Reassembles one split frame inside the lazy `wire_in` slab and dispatches it when complete.
//
// Example:
//   chunk = remaining frame tail, pos = 0, wire_in contains partial header/payload
//   returns: should_continue, ok = true, pos advances to end of frame
fn process_buffered_wire_in_frame(
    slot:   H2EdgeSlot&,
    chunk:  const u8[:],
    pos:    i64&,
    now_ms: u64,
) -> bool, bool {
    let hdr_ready, ok_hdr = pull_into_wire_in(slot, chunk, pos, rfc::H2_FRAME_HEADER_LEN);
    guard ok_hdr else { return false, false; }
    let wi_idx = core::nest_lookup(g_h2_edge_wire_ins[..], slot.wire_in_h);
    guard hdr_ready && wi_idx >= 0 && wi_idx < g_h2_edge_wire_ins.len else {
        return false, true;
    }
    let wi_buf .= g_h2_edge_wire_ins[wi_idx].value.buf;
    guard wi_buf.len >= rfc::H2_FRAME_HEADER_LEN else {
        return false, true;
    }

    let hdr, hdr_err = parse_frame_header(
        wi_buf[..rfc::H2_FRAME_HEADER_LEN], slot.conn.local_max_frame_size,
    );
    if hdr_err != rfc::H2_ERR_NO_ERROR {
        release_edge_wire_in(slot);
        return false, fail_edge_connection(slot, hdr_err);
    }
    let total_len = rfc::H2_FRAME_HEADER_LEN + hdr.length;
    guard total_len <= H2_EDGE_WIRE_IN_CAP else {
        release_edge_wire_in(slot);
        return false, fail_edge_connection(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let frame_ready, ok_pay = pull_into_wire_in(slot, chunk, pos, total_len);
    guard ok_pay else { return false, false; }
    let wi_idx2 = core::nest_lookup(g_h2_edge_wire_ins[..], slot.wire_in_h);
    guard frame_ready && wi_idx2 >= 0 && wi_idx2 < g_h2_edge_wire_ins.len else {
        return false, true;
    }
    let wi_buf2 .= g_h2_edge_wire_ins[wi_idx2].value.buf;
    guard total_len >= 0 && total_len <= wi_buf2.len else {
        return false, true;
    }

    let ok_disp = dispatch_edge_frame(slot, wi_buf2[..total_len], now_ms);
    release_edge_wire_in(slot);
    return ok_disp && (pos < chunk.len), ok_disp;
}

// Processes a complete frame directly from `chunk[pos..]` or stages a partial frame into `wire_in`.
//
// Example:
//   chunk = full 9-byte PING ACK frame, pos = 0
//   returns: should_continue = false, ok = true, pos = 17
fn process_direct_chunk_frame(
    slot:   H2EdgeSlot&,
    chunk:  const u8[:],
    pos:    i64&,
    now_ms: u64,
) -> bool, bool {
    let start_pos = pos;
    guard start_pos >= 0 && start_pos <= chunk.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let rem = chunk.len - start_pos;
    if rem < rfc::H2_FRAME_HEADER_LEN {
        let wi_idx = ensure_edge_wire_in(slot);
        guard wi_idx >= 0 && wi_idx < g_h2_edge_wire_ins.len &&
              g_h2_edge_wire_ins[wi_idx].value.buf.try_append(chunk[start_pos..]) else {
            return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        pos = chunk.len;
        return false, true;
    }

    let hdr_end = min(max(start_pos + rfc::H2_FRAME_HEADER_LEN, start_pos), chunk.len);
    guard hdr_end >= start_pos && hdr_end <= chunk.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let hdr, hdr_err = parse_frame_header(chunk[start_pos..hdr_end], slot.conn.local_max_frame_size);
    if hdr_err != rfc::H2_ERR_NO_ERROR {
        return false, fail_edge_connection(slot, hdr_err);
    }
    let total_len = rfc::H2_FRAME_HEADER_LEN + hdr.length;
    if rem < total_len {
        let wi_idx = ensure_edge_wire_in(slot);
        guard wi_idx >= 0 && wi_idx < g_h2_edge_wire_ins.len &&
              g_h2_edge_wire_ins[wi_idx].value.buf.try_append(chunk[start_pos..]) else {
            return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        pos = chunk.len;
        return false, true;
    }

    let next_pos = min(max(start_pos + total_len, start_pos), chunk.len);
    guard next_pos >= start_pos && next_pos <= chunk.len else {
        return false, fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let frame_slice = chunk[start_pos..next_pos];
    pos = next_pos;
    let ok_disp = dispatch_edge_frame(slot, frame_slice, now_ms);
    return ok_disp && (pos < chunk.len), ok_disp;
}
