// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/3 edge QPACK stream handling and event queue delivery.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_http3;

import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.io.molt;
import core.io.nest;
import core.math;
import core.ufcs;
import http.headers;
import http.headers.lexical;
import http3.connection_internal;
import http3.framing;
import http3.internal;
import http3.qpack;
import http3.qpack_codec;
import http3.stream_internal;
import http3.types;
import quic.packet;
import rfc.http;
import rfc.h3_quic;
import .server_session;
import .edge_session_state;
import .edge_session_streams;
import .edge_session_response;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

enum H3QpackStreamKind {
    // Peer QPACK encoder stream (0x02): feeds `slot.qpack_dec_table`.
    Encoder,
    // Peer QPACK decoder stream (0x03): feeds `slot.qpack_enc_table`.
    Decoder,
}

fn step_qpack_stream_instr(slot_idx: i64, buf: const u8[:], off: i64&, kind: H3QpackStreamKind) -> bool, bool {
    let cur = off;
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && cur >= 0 && cur < buf.len else {
        return true, true;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if kind == H3QpackStreamKind.Encoder {
        let next_off, qerr = qpack_process_encoder_instruction(slot.qpack_dec_table, buf, cur as u64);
        if qerr == QpackError.None {
            off = next_off as i64;
            return false, true;
        }
        if h3_internal::is_qpack_enc_instr_incomplete(slot.qpack_dec_table.max_capacity_bytes, buf, cur) {
            return true, true;
        }
        return true, emit_h3_protocol_error(
            slot_idx, slot.peer_qenc_stream_id, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR,
        );
    }
    let next_off, qerr = qpack_process_decoder_instruction(slot.qpack_enc_table, buf, cur as u64);
    if qerr == QpackError.None {
        off = next_off as i64;
        return false, true;
    }
    if h3_internal::is_qpack_dec_instr_incomplete(buf, cur) {
        return true, true;
    }
    return true, emit_h3_protocol_error(
        slot_idx, slot.peer_qdec_stream_id, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR,
    );
}

fn drain_qpack_stream_buf<B>(slot_idx: i64, rx_buf: B&, kind: H3QpackStreamKind) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false, false; }
    let buf = rx_buf[..];
    var off: i64 = 0;
    for _ in buf.len {
        if off >= buf.len { break; }
        let stop, ok = step_qpack_stream_instr(slot_idx, buf, off, kind);
        if stop {
            if !ok { return false, false; }
            break;
        }
    }
    rx_buf.compact_wire_buffer(off);
    return off > 0, true;
}

fn replay_ready_qpack_streams(slot_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    // RFC 9204 Section 2.2.1: Blocked Decoding - Unblock streams satisfied by new encoder instructions.
    loop {
        let b_entry, has_ready = h3_internal::pop_ready_blocked_qpack_stream(slot.qpack_dec_table);
        if !has_ready {
            return true;
        }
        h3_internal::qpack_free_blocked_buf(b_entry.data_slot);
        guard replay_unblocked_stream(slot_idx, b_entry.stream_id) else { return false; };
    }
    return true;
}

fn emit_qpack_rx_overflow(slot_idx: i64, kind: H3QpackStreamKind) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if kind == H3QpackStreamKind.Encoder {
        return emit_h3_protocol_error(
            slot_idx, slot.peer_qenc_stream_id, rfc::H3_ERR_QPACK_ENCODER_STREAM_ERROR,
        );
    }
    return emit_h3_protocol_error(
        slot_idx, slot.peer_qdec_stream_id, rfc::H3_ERR_QPACK_DECODER_STREAM_ERROR,
    );
}

inline fn append_qpack_rx_slice<B>(rx_buf: B&, data: const u8[:], rem_off: i64&) -> bool {
    let cur = rem_off;
    let room = rx_buf.cap - rx_buf.len;
    guard room > 0 && cur >= 0 && cur < data.len else { return false; }
    let take = min(room, data.len - cur);
    let end_i = cur + take;
    guard take > 0 && end_i >= cur && end_i <= data.len && rx_buf.try_append(data[cur..end_i]) else { return false; }
    rem_off = end_i;
    return true;
}

fn step_qpack_stream_chunk<B>(
    slot_idx: i64,
    rx_buf:   B&,
    data:     const u8[:],
    rem_off:  i64&,
    kind:     H3QpackStreamKind,
) -> bool, bool {
    let added = append_qpack_rx_slice(rx_buf, data, rem_off);
    let progressed, drain_ok = drain_qpack_stream_buf(slot_idx, rx_buf, kind);
    if !drain_ok { return true, false; }
    if progressed || added { return false, true; }
    if rx_buf.len >= rx_buf.cap {
        return true, emit_qpack_rx_overflow(slot_idx, kind);
    }
    return true, true;
}

fn feed_h3_qpack_stream_bytes<B>(
    slot_idx: i64,
    rx_buf:   B&,
    data:     const u8[:],
    kind:     H3QpackStreamKind,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    var rem_off: i64 = 0;
    let max_iters = goose_core::add_sat_i64(data.len, 2);
    for _ in max_iters {
        if rem_off >= data.len && rx_buf.len == 0 { break; }
        let stop, ok = step_qpack_stream_chunk(slot_idx, rx_buf, data, rem_off, kind);
        if stop {
            guard ok else { return false; }
            break;
        }
    }
    if kind == H3QpackStreamKind.Encoder {
        guard replay_ready_qpack_streams(slot_idx) else { return false; }
        guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
        let slot .= g_h3_edge_slots[slot_idx].value;
        if slot.qpack_dec_table.insert_count > slot.qpack_dec_acked_count {
            let inc = slot.qpack_dec_table.insert_count - slot.qpack_dec_acked_count;
            let ub_idx = ensure_h3_uni_bufs(slot);
            if ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len &&
               encode_qpack_insert_count_inc(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, inc) {
                slot.qpack_dec_acked_count = slot.qpack_dec_table.insert_count;
            }
        }
        return true;
    }
    return true;
}

fn feed_known_uni_stream_bytes(
    slot_idx:  i64,
    stream_id: u64,
    data:      const u8[:],
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if slot.has_peer_ctrl && slot.peer_ctrl_stream_id == stream_id {
        return feed_h3_control_bytes(slot_idx, data);
    }
    let ub_idx = ensure_h3_uni_bufs(slot);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
    if slot.has_peer_qenc && slot.peer_qenc_stream_id == stream_id {
        return feed_h3_qpack_stream_bytes(
            slot_idx, g_h3_edge_uni_bufs[ub_idx].value.qenc_rx_buf, data, H3QpackStreamKind.Encoder,
        );
    }
    return feed_h3_qpack_stream_bytes(
        slot_idx, g_h3_edge_uni_bufs[ub_idx].value.qdec_rx_buf, data, H3QpackStreamKind.Decoder,
    );
}

fn dispatch_uni_stream_payload(
    slot_idx:  i64,
    stream_id: u64,
    data:      const u8[:],
    end_flag:  H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let is_ctrl = slot.has_peer_ctrl && slot.peer_ctrl_stream_id == stream_id;
    let is_qenc = slot.has_peer_qenc && slot.peer_qenc_stream_id == stream_id;
    let is_qdec = slot.has_peer_qdec && slot.peer_qdec_stream_id == stream_id;
    if !is_ctrl && !is_qenc && !is_qdec {
        if end_flag == H3EdgeEndFlag.Fin {
            remove_ignored_uni_stream(slot, stream_id);
        }
        return true;
    }
    if data.len > 0 {
        guard feed_known_uni_stream_bytes(slot_idx, stream_id, data) else { return false; };
    }
    if end_flag == H3EdgeEndFlag.Fin {
        // RFC 9114 Section 6.2.1 & RFC 9204 Section 4.2: Critical uni streams MUST NOT close.
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_CLOSED_CRITICAL_STREAM);
    }
    return true;
}

fn assign_uni_stream_type(
    slot_idx:  i64,
    stream_id: u64,
    stype:     u64,
    end_flag:  H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false, false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if stype == rfc::H3_STREAM_CONTROL {
        if slot.has_peer_ctrl {
            return false, emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
        }
        slot.has_peer_ctrl = true;
        slot.peer_ctrl_stream_id = stream_id;
        return false, true;
    }
    if stype == rfc::H3_STREAM_PUSH {
        // RFC 9114 Section 6.2.2: Push Streams - Client-initiated push stream is H3_STREAM_CREATION_ERROR.
        return false, emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
    }
    if stype == rfc::H3_STREAM_QPACK_ENCODER {
        if slot.has_peer_qenc {
            return false, emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
        }
        slot.has_peer_qenc = true;
        slot.peer_qenc_stream_id = stream_id;
        return false, true;
    }
    if stype == rfc::H3_STREAM_QPACK_DECODER {
        if slot.has_peer_qdec {
            return false, emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
        }
        slot.has_peer_qdec = true;
        slot.peer_qdec_stream_id = stream_id;
        return false, true;
    }
    // RFC 9114 Section 6.2: Unidirectional Streams - Unknown/GREASE uni stream types are ignored.
    if end_flag == H3EdgeEndFlag.Open {
        if !add_ignored_uni_stream(slot, stream_id) {
            return false, emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
    }
    return true, true;
}

inline fn is_critical_uni_stream(slot: const H3EdgeSlot&, stream_id: u64) -> bool {
    return (slot.has_peer_ctrl && slot.peer_ctrl_stream_id == stream_id)
        || (slot.has_peer_qenc && slot.peer_qenc_stream_id == stream_id)
        || (slot.has_peer_qdec && slot.peer_qdec_stream_id == stream_id);
}

fn is_known_uni_stream(slot: const H3EdgeSlot&, stream_id: u64) -> bool {
    return is_critical_uni_stream(slot, stream_id) || is_ignored_uni_stream(slot, stream_id);
}

fn open_and_dispatch_uni_stream(
    slot_idx:  i64,
    stream_id: u64,
    data:      const u8[:],
    end_flag:  H3EdgeEndFlag,
) -> bool {
    var pos: i64 = 0;
    let stype, resolved, step_ok = decode_uni_stream_type_step(slot_idx, stream_id, data, pos, end_flag);
    if !step_ok {
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    if !resolved { return true; }
    let ignored, assign_ok = assign_uni_stream_type(slot_idx, stream_id, stype, end_flag);
    if !assign_ok || ignored { return assign_ok; }
    guard pos >= 0 && pos <= data.len else { return false; }
    return dispatch_uni_stream_payload(slot_idx, stream_id, data[pos..], end_flag);
}

// Feeds QUIC unidirectional stream bytes into an HTTP/3 edge session.
fn h3_edge_feed_uni_stream(
    sess:      H3EdgeSession&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    if !ok || slot_idx < 0 || slot_idx >= g_h3_edge_slots.len {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if slot.conn_failed {
        return false;
    }
    if (stream_id & rfc::QUIC_STREAM_TYPE_MASK) != rfc::QUIC_CLIENT_UNI_TYPE || stream_id > rfc::QUIC_VARINT_MAX {
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
    }
    let end_flag = if fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    if is_known_uni_stream(slot, stream_id) {
        return dispatch_uni_stream_payload(slot_idx, stream_id, data, end_flag);
    }
    if data.len == 0 && fin && find_pending_uni_idx(slot, stream_id) < 0 {
        return true;
    }
    return open_and_dispatch_uni_stream(slot_idx, stream_id, data, end_flag);
}

// Feeds QUIC bidirectional request stream bytes into an HTTP/3 edge session.
fn h3_edge_feed_bidi_stream(
    sess:      H3EdgeSession&,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    if !ok || slot_idx < 0 || slot_idx >= g_h3_edge_slots.len {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if slot.conn_failed {
        return false;
    }
    if (stream_id & rfc::QUIC_STREAM_TYPE_MASK) != rfc::QUIC_CLIENT_BIDI_TYPE || stream_id > rfc::QUIC_VARINT_MAX {
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_STREAM_CREATION);
    }
    if is_reset_bidi_stream(slot, stream_id) {
        return true;
    }
    let st_idx, _ = find_or_create_h3_stream(slot_idx, stream_id);
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.errored {
        return true;
    }
    if st.finished && data.len > 0 {
        return emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    let end_flag = if fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    return feed_bidi_stream_bytes(slot_idx, st_idx, data, end_flag);
}

fn reset_h3_uni_stream(slot_idx: i64, stream_id: u64) {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if is_critical_uni_stream(slot, stream_id) {
        // RFC 9114 Section 6.2.1 & RFC 9204 Section 4.2: Critical uni streams MUST NOT close.
        let _ = emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_CLOSED_CRITICAL_STREAM);
        return;
    }
    remove_ignored_uni_stream(slot, stream_id);
    let p_idx = find_pending_uni_idx(slot, stream_id);
    if p_idx >= 0 && p_idx < slot.uni_pending.len {
        slot.uni_pending[p_idx] = H3EdgeUniPending { .. };
    }
}

// Notifies the HTTP/3 edge session that QUIC stream `stream_id` was reset or stopped.
fn h3_edge_reset_stream(sess: H3EdgeSession&, stream_id: u64) {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if (stream_id & rfc::QUIC_STREAM_TYPE_MASK) == rfc::QUIC_CLIENT_UNI_TYPE {
        reset_h3_uni_stream(slot_idx, stream_id);
        return;
    }
    guard (stream_id & rfc::QUIC_STREAM_TYPE_MASK) == rfc::QUIC_CLIENT_BIDI_TYPE else { return; }
    var prev: i64 = -1;
    var curr = slot.stream_head;
    for _ in g_h3_edge_streams.len {
        guard curr >= 0 && curr < g_h3_edge_streams.len else { break; }
        let st .= g_h3_edge_streams[curr].value;
        let next_st = st.next_stream;
        if st.stream_id == stream_id {
            st.errored = true;
            st.finished = true;
            cleanup_h3_stream_resources(slot_idx, curr);
            unlink_h3_stream_node(slot, prev, curr);
            let ub_idx = ensure_h3_uni_bufs(slot);
            let cancel_ok = ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len &&
                encode_qpack_stream_cancel(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, stream_id);
            if !cancel_ok && !slot.pending_qpack_cancels.try_push(stream_id) {
                let _ = emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
            break;
        }
        prev = curr;
        curr = next_st;
    }
    if !record_reset_bidi_stream(slot, stream_id) {
        let _ = emit_h3_protocol_error(slot_idx, stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
}

fn pop_h3_event_for_poll(sess: H3EdgeSession&) -> i64, i64, bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    if !ok || slot_idx < 0 || slot_idx >= g_h3_edge_slots.len {
        return -1, -1, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ev_h, has_ev = core::nest_fifo_pop(g_h3_edge_events[..], slot.ev_fifo);
    let ev_idx = ev_h.slot_idx;
    guard has_ev && ev_idx >= 0 && ev_idx < g_h3_edge_events.len else {
        return -1, -1, false;
    }
    let ev .= g_h3_edge_events[ev_idx].value;
    slot.queued_events = goose_core::sub_sat_i64(slot.queued_events, 1);
    if ev.chunk_idx >= 0 {
        slot.queued_data_chunks = goose_core::sub_sat_i64(slot.queued_data_chunks, 1);
    }
    release_h3_slot_ev_hdr(slot);
    release_h3_slot_ev_data(slot);
    return slot_idx, ev_idx, true;
}

fn stage_h3_event_data(slot: H3EdgeSlot&, ev: H3EdgeQueuedEvent&) -> const u8[:] {
    let ch_idx = ev.chunk_idx;
    if ch_idx < 0 || ch_idx >= g_h3_edge_chunks.len {
        return "";
    }
    let ch_ns .= g_h3_edge_chunks[ch_idx];
    guard ch_ns.molt.phase == core::MoltPhase.Live else { return ""; }
    slot.ev_data_h = core::NestHandle { slot_idx: ch_idx, generation: ch_ns.molt.generation };
    ev.chunk_idx = -1;
    let ch_buf .= ch_ns.value.buf;
    let blen = ch_buf.len;
    guard blen >= 0 && blen <= ch_buf.cap else {
        release_h3_slot_ev_data(slot);
        return "";
    };
    return ch_buf[..blen];
}

inline fn clear_h3_edge_event_inplace(out_ev: H3EdgeEvent&) {
    out_ev.kind = H3EdgeEventKind.None;
    out_ev.stream_id = 0;
    out_ev.headers.clear();
    out_ev.data = "";
    out_ev.end_stream = false;
    out_ev.error_code = 0;
}

fn copy_header_view_to_stack_map(hv: const http::HeaderView&, out_map: http::HeaderMap&) -> bool {
    out_map.clear();
    for &ent in hv.entries {
        let name = http::header_view_name(hv, ent);
        let val = http::header_view_value(hv, ent);
        guard http::append_header(out_map, name, val) else {
            out_map.clear();
            return false;
        };
        if http::is_sensitive(ent) && out_map.entries.len > 0 {
            let last_idx = out_map.entries.len - 1;
            out_map.entries[last_idx].flags = out_map.entries[last_idx].flags | http::HEADER_FLAG_SENSITIVE;
        }
    }
    return true;
}

fn can_legacy_poll_h3_head(sess: const H3EdgeSession&) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return true; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let head = slot.ev_fifo.head as i64;
    guard head >= 0 && head < g_h3_edge_events.len else { return true; }
    let h_idx = g_h3_edge_events[head].value.hdr_idx;
    guard h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len else { return true; }
    let hb .= g_h3_edge_hdr_bufs[h_idx].value;
    return hb.raw.len <= 8192 && hb.entries.len <= 128;
}

inline fn set_h3_event_meta(out_ev: H3EdgeEvent&, ev: const H3EdgeQueuedEvent&) {
    out_ev.kind = ev.kind;
    out_ev.stream_id = ev.stream_id;
    out_ev.end_stream = ev.end_stream;
    out_ev.error_code = ev.error_code;
}

fn finish_h3_poll_event(
    slot:   H3EdgeSlot&,
    ev:     H3EdgeQueuedEvent&,
    ev_idx: i64,
    out_ev: H3EdgeEvent&,
    hdr_ok: bool,
) -> bool {
    if !hdr_ok {
        clear_h3_edge_event_inplace(out_ev);
        free_h3_event_node(ev_idx);
        return false;
    }
    out_ev.data = stage_h3_event_data(slot, ev);
    free_h3_event_node(ev_idx);
    return true;
}

// Polls the next queued HTTP/3 server event, leaving > 8 KiB / > 128-entry events queued and returning false.
fn h3_edge_poll_event(sess: H3EdgeSession&, out_ev: H3EdgeEvent&) -> bool {
    clear_h3_edge_event_inplace(out_ev);
    guard can_legacy_poll_h3_head(sess) else { return false; }
    let slot_idx, ev_idx, ok = pop_h3_event_for_poll(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len &&
          ev_idx >= 0 && ev_idx < g_h3_edge_events.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ev .= g_h3_edge_events[ev_idx].value;
    set_h3_event_meta(out_ev, ev);
    var hdr_ok = true;
    let h_idx = ev.hdr_idx;
    if h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len {
        let hb .= g_h3_edge_hdr_bufs[h_idx].value;
        let hv = http::HeaderView { entries: hb.entries[..], raw: hb.raw[..] };
        hdr_ok = copy_header_view_to_stack_map(hv, out_ev.headers);
    }
    return finish_h3_poll_event(slot, ev, ev_idx, out_ev, hdr_ok);
}

// Polls the next queued HTTP/3 server event with 64 KiB `OverflowArena` header spill support.
fn h3_edge_poll_event_spill(
    sess:      H3EdgeSession&,
    out_ev:    H3EdgeEvent&,
    out_arena: http::OverflowArena&,
) -> bool {
    out_ev = H3EdgeEvent { .. };
    http::reset_overflow_arena(out_arena);
    let slot_idx, ev_idx, ok = pop_h3_event_for_poll(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len &&
          ev_idx >= 0 && ev_idx < g_h3_edge_events.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ev .= g_h3_edge_events[ev_idx].value;
    set_h3_event_meta(out_ev, ev);
    var hdr_ok = true;
    let h_idx = ev.hdr_idx;
    if h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len {
        let hb .= g_h3_edge_hdr_bufs[h_idx].value;
        let hv = http::HeaderView { entries: hb.entries[..], raw: hb.raw[..] };
        hdr_ok = http::header_view_copy_to_spill(hv, out_ev.headers, out_arena);
        if !hdr_ok { http::reset_overflow_arena(out_arena); }
    }
    return finish_h3_poll_event(slot, ev, ev_idx, out_ev, hdr_ok);
}

// Polls the next queued HTTP/3 server event into a zero-copy `H3EdgeEventView`.
fn h3_edge_poll_event_view(sess: H3EdgeSession&, out_ev: H3EdgeEventView&) -> bool {
    out_ev = H3EdgeEventView { .. };
    let slot_idx, ev_idx, ok = pop_h3_event_for_poll(sess);
    if !ok || slot_idx < 0 || slot_idx >= g_h3_edge_slots.len ||
       ev_idx < 0 || ev_idx >= g_h3_edge_events.len {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ev .= g_h3_edge_events[ev_idx].value;
    var hdr_view = http::HeaderView { .. };
    let h_idx = ev.hdr_idx;
    if h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len {
        let hb_ns .= g_h3_edge_hdr_bufs[h_idx];
        if hb_ns.molt.phase == core::MoltPhase.Live {
            slot.ev_hdr_h = core::NestHandle { slot_idx: h_idx, generation: hb_ns.molt.generation };
            ev.hdr_idx = -1;
            let hb .= hb_ns.value;
            hdr_view = http::HeaderView { entries: hb.entries[..], raw: hb.raw[..] };
        }
    }
    out_ev = H3EdgeEventView {
        kind:       ev.kind,
        stream_id:  ev.stream_id,
        headers:    hdr_view,
        data:       stage_h3_event_data(slot, ev),
        end_stream: ev.end_stream,
        error_code: ev.error_code,
    };
    free_h3_event_node(ev_idx);
    return true;
}
