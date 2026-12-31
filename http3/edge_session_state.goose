// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/3 edge session slot, pool, and unidirectional-stream state helpers.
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
import .edge_session_streams;
import .edge_session_events;
import .edge_session_response;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

inline fn zero_clear<B>(buf: B&) {
    if buf.len > 0 { core::secure_zeroize_slice(buf[..]); }
    buf.clear();
}

fn resolve_h3_edge_slot(sess: const H3EdgeSession&) -> i64, bool {
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    let idx = core::nest_lookup(g_h3_edge_slots[..], h);
    return idx, idx >= 0;
}

fn ensure_h3_uni_bufs(slot: H3EdgeSlot&) -> i64 {
    let cur = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    if cur >= 0 { return cur; }
    let h, ok = core::nest_arena_acquire_with(g_h3_edge_uni_bufs, g_h3_edge_uni_bufs_fs, 0) { u =>
        u.ctrl_payload_buf.clear();
        u.qenc_rx_buf.clear();
        u.qdec_rx_buf.clear();
        u.qenc_tx_buf.clear();
        u.qdec_tx_buf.clear();
    };
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_h3_edge_uni_bufs.len else { return -1; }
    slot.uni_bufs_h = h;
    return h.slot_idx;
}

fn release_h3_uni_bufs(slot: H3EdgeSlot&) {
    let h = slot.uni_bufs_h;
    slot.uni_bufs_h = core::NestHandle { .. };
    let _ = core::nest_release_with(g_h3_edge_uni_bufs[..], g_h3_edge_uni_bufs_fs, h) { u =>
        zero_clear(u.ctrl_payload_buf);
        zero_clear(u.qenc_rx_buf);
        zero_clear(u.qdec_rx_buf);
        zero_clear(u.qenc_tx_buf);
        zero_clear(u.qdec_tx_buf);
    };
}

fn alloc_h3_chunk() -> i64 {
    let h, ok = core::nest_arena_acquire_with(
        g_h3_edge_chunks, g_h3_edge_chunks_fs, H3_EDGE_MAX_GLOBAL_CHUNKS as i32,
    ) { ch =>
        ch.next_chunk = -1;
        ch.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h3_edge_chunks.len else { return -1; }
    return idx;
}

fn free_h3_chunk(idx: i64) {
    guard idx >= 0 && idx < g_h3_edge_chunks.len else { return; }
    let ns .= g_h3_edge_chunks[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_h3_edge_chunks[..], g_h3_edge_chunks_fs, h) { ch =>
        ch.next_chunk = -1;
        zero_clear(ch.buf);
    };
}

fn free_h3_chunk_chain(head: i64) {
    var curr = head;
    for _ in g_h3_edge_chunks.len {
        guard curr >= 0 && curr < g_h3_edge_chunks.len else { break; }
        let next_id = g_h3_edge_chunks[curr].value.next_chunk;
        free_h3_chunk(curr);
        curr = next_id;
    }
}

fn alloc_h3_hdr_accum() -> i64 {
    let h, ok = core::nest_arena_acquire_with(
        g_h3_edge_hdr_accums, g_h3_edge_hdr_accums_fs, H3_EDGE_MAX_GLOBAL_HDR_ACCUMS as i32,
    ) { acc =>
        acc.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h3_edge_hdr_accums.len else { return -1; }
    return idx;
}

fn free_h3_hdr_accum(idx: i64) {
    guard idx >= 0 && idx < g_h3_edge_hdr_accums.len else { return; }
    let ns .= g_h3_edge_hdr_accums[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_h3_edge_hdr_accums[..], g_h3_edge_hdr_accums_fs, h) { acc =>
        zero_clear(acc.buf);
    };
}

fn alloc_h3_hdr_buf() -> i64 {
    let h, ok = core::nest_arena_acquire_with(
        g_h3_edge_hdr_bufs, g_h3_edge_hdr_bufs_fs, H3_EDGE_MAX_GLOBAL_HDR_BUFS as i32,
    ) { hb =>
        hb.entries.clear();
        hb.raw.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h3_edge_hdr_bufs.len else { return -1; }
    return idx;
}

fn free_h3_hdr_buf(idx: i64) {
    guard idx >= 0 && idx < g_h3_edge_hdr_bufs.len else { return; }
    let ns .= g_h3_edge_hdr_bufs[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_h3_edge_hdr_bufs[..], g_h3_edge_hdr_bufs_fs, h) { hb =>
        hb.entries.clear();
        zero_clear(hb.raw);
    };
}

fn alloc_h3_event_node(allow_fatal: bool = false) -> i64 {
    let limit = if allow_fatal { 0 } else { H3_EDGE_MAX_GLOBAL_EVENTS as i32 };
    let h, ok = core::nest_arena_acquire(
        g_h3_edge_events, g_h3_edge_events_fs, limit, H3EdgeQueuedEvent { .. },
    );
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_h3_edge_events.len else { return -1; }
    return h.slot_idx;
}

fn free_h3_event_node(idx: i64) {
    guard idx >= 0 && idx < g_h3_edge_events.len else { return; }
    let ns .= g_h3_edge_events[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let hdr_i = ns.value.hdr_idx;
    let chk_i = ns.value.chunk_idx;
    guard core::nest_release(g_h3_edge_events[..], g_h3_edge_events_fs, h) else { return; }
    if hdr_i >= 0 { free_h3_hdr_buf(hdr_i); }
    if chk_i >= 0 { free_h3_chunk(chk_i); }
}

fn enqueue_h3_event(
    slot_idx:   i64,
    kind:       H3EdgeEventKind,
    stream_id:  u64,
    hdr_idx:    i64,
    chunk_idx:  i64,
    end_stream: bool,
    error_code: u64,
) -> bool {
    var committed = false;
    defer if !committed {
        free_h3_hdr_buf(hdr_idx);
        free_h3_chunk(chunk_idx);
    };
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let is_fatal = kind == H3EdgeEventKind.ProtocolError;
    if !is_fatal && slot.queued_events >= H3_EDGE_MAX_QUEUED_EVENTS_PER_SESSION {
        return false;
    }
    if chunk_idx >= 0 && slot.queued_data_chunks >= H3_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION {
        return false;
    }
    let ev_idx = alloc_h3_event_node(is_fatal);
    guard ev_idx >= 0 && ev_idx < g_h3_edge_events.len else { return false; }
    let ev_ns .= g_h3_edge_events[ev_idx];
    ev_ns.value = H3EdgeQueuedEvent {
        kind:       kind,
        stream_id:  stream_id,
        hdr_idx:    hdr_idx,
        chunk_idx:  chunk_idx,
        end_stream: end_stream,
        error_code: error_code,
    };

    slot.queued_events = goose_core::add_sat_i64(slot.queued_events, 1);
    if chunk_idx >= 0 {
        slot.queued_data_chunks = goose_core::add_sat_i64(slot.queued_data_chunks, 1);
    }
    let ev_h = core::NestHandle { slot_idx: ev_idx, generation: ev_ns.molt.generation };
    let _ = core::nest_fifo_push(g_h3_edge_events[..], slot.ev_fifo, ev_h);
    committed = true;
    return true;
}

fn emit_h3_protocol_error(slot_idx: i64, stream_id: u64, error_code: u64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.conn_failed {
        slot.conn_failed = true;
        let _ = enqueue_h3_event(
            slot_idx, H3EdgeEventKind.ProtocolError, stream_id, -1, -1, false, error_code,
        );
    }
    return false;
}

inline fn release_h3_stream_handles(hdr_acc_i: i64, blocked_h: i64, trailer_i: i64) {
    if hdr_acc_i >= 0 { free_h3_hdr_accum(hdr_acc_i); }
    if blocked_h >= 0 { free_h3_chunk_chain(blocked_h); }
    if trailer_i >= 0 { free_h3_hdr_buf(trailer_i); }
}

fn cleanup_h3_stream_resources(slot_idx: i64, st_idx: i64) {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    let acc_i = st.hdr_accum_idx;
    let blk_h = st.blocked_head;
    let tr_i = st.deferred_trailers_idx;
    st.hdr_accum_idx = -1;
    st.blocked_head = -1;
    st.blocked_tail = -1;
    st.blocked_bytes = 0;
    st.blocked_has_fin = false;
    st.blocked_on_qpack = false;
    st.deferred_trailers_idx = -1;
    st.hdr_buf.clear();
    let _ = qpack_unblock_stream(slot.qpack_dec_table, st.stream_id);
    release_h3_stream_handles(acc_i, blk_h, tr_i);
}

fn emit_h3_stream_reset(slot_idx: i64, st_idx: i64, error_code: u64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    if st.errored { return !slot.conn_failed; }
    st.errored = true;
    st.finished = true;
    cleanup_h3_stream_resources(slot_idx, st_idx);
    if !enqueue_h3_event(slot_idx, H3EdgeEventKind.StreamReset, st.stream_id, -1, -1, true, error_code) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return !slot.conn_failed;
}

inline fn release_h3_slot_ev_hdr(slot: H3EdgeSlot&) {
    let h = slot.ev_hdr_h;
    slot.ev_hdr_h = core::NestHandle { .. };
    if h.generation != 0 { free_h3_hdr_buf(h.slot_idx); }
}

inline fn release_h3_slot_ev_data(slot: H3EdgeSlot&) {
    let h = slot.ev_data_h;
    slot.ev_data_h = core::NestHandle { .. };
    if h.generation != 0 { free_h3_chunk(h.slot_idx); }
}

fn wipe_h3_edge_slot_secrets(slot: H3EdgeSlot&) {
    release_h3_slot_ev_data(slot);
    release_h3_slot_ev_hdr(slot);
    release_h3_uni_bufs(slot);
    qpack_release_all_blocked(slot.qpack_dec_table);
    qpack_release_all_blocked(slot.qpack_enc_table);
    let dec_n = min(slot.qpack_dec_table.arena_write_pos as i64, slot.qpack_dec_table.arena.len);
    if dec_n > 0 && dec_n <= slot.qpack_dec_table.arena.len {
        core::secure_zeroize_slice(slot.qpack_dec_table.arena[..dec_n]);
    }
    let enc_n = min(slot.qpack_enc_table.arena_write_pos as i64, slot.qpack_enc_table.arena.len);
    if enc_n > 0 && enc_n <= slot.qpack_enc_table.arena.len {
        core::secure_zeroize_slice(slot.qpack_enc_table.arena[..enc_n]);
    }
}

fn reset_h3_edge_slot_inplace(slot: H3EdgeSlot&) {
    wipe_h3_edge_slot_secrets(slot);
    slot.conn_failed = false;
    slot.has_peer_ctrl = false;
    slot.peer_ctrl_stream_id = 0;
    slot.has_peer_qenc = false;
    slot.peer_qenc_stream_id = 0;
    slot.has_peer_qdec = false;
    slot.peer_qdec_stream_id = 0;
    slot.peer_settings_received = false;
    slot.peer_settings = rfc::H3Settings { .. };
    slot.local_settings = rfc::H3Settings { .. };
    slot.peer_goaway_seen = false;
    slot.peer_goaway_id = 0;
    slot.has_max_push_id = false;
    slot.max_push_id = 0;
    slot.ctrl_stage = H3EdgeCtrlStage.ReadHeader;
    slot.ctrl_hdr_buf.clear();
    slot.ctrl_frame_type = 0;
    slot.ctrl_remaining = 0;
    slot.ctrl_empty_streak = 0;
    slot.ctrl_glitch_count = 0;
    slot.uni_bufs_h = core::NestHandle { .. };
    slot.pending_qpack_acks.clear();
    slot.pending_qpack_ack_rics.clear();
    slot.pending_qpack_cancels.clear();
    slot.qpack_dec_acked_count = 0;
    slot.allow_dynamic_qpack_enc = false;
    slot.qpack_enc_activated = false;
    slot.uni_pending.clear();
    slot.ignored_uni_head = -1;
    slot.ignored_uni_count = 0;
    // RFC 9204 Section 3.2.1: Dynamic Table Capacity - Initial decoder capacity MUST be 0 until instructed.
    reset_qpack_table_inplace(
        slot.qpack_dec_table, H3_EDGE_QPACK_DEFAULT_CAP, H3_EDGE_QPACK_DEFAULT_BLOCKED, 0,
    );
    reset_qpack_table_inplace(
        slot.qpack_enc_table, H3_EDGE_QPACK_DEFAULT_CAP, H3_EDGE_QPACK_DEFAULT_BLOCKED, 0,
    );
    slot.stream_head = -1;
    slot.stream_count = 0;
    slot.reset_bidi_ids.clear();
    slot.has_reset_bidi_floor = false;
    slot.reset_bidi_floor = 0;
    slot.ev_fifo = core::NestFifo { .. };
    slot.queued_events = 0;
    slot.queued_data_chunks = 0;
    slot.ev_data_h = core::NestHandle { .. };
    slot.ev_hdr_h = core::NestHandle { .. };
    slot.tls_sni.clear();
    slot.tiny_data_limiter = core::TokenBucket {
        tokens:         H3_EDGE_TINY_DATA_BURST,
        burst:          H3_EDGE_TINY_DATA_BURST,
        rate_per_sec:   H3_EDGE_TINY_DATA_RATE,
        last_refill_ms: current_h3_edge_ms(),
    };
}

fn free_h3_stream_slot(st_idx: i64) {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return; }
    let ns .= g_h3_edge_streams[st_idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: st_idx, generation: ns.molt.generation };
    let acc_i = ns.value.hdr_accum_idx;
    let blk_h = ns.value.blocked_head;
    let tr_i = ns.value.deferred_trailers_idx;
    guard core::nest_release(g_h3_edge_streams[..], g_h3_edge_streams_fs, h) else { return; }
    release_h3_stream_handles(acc_i, blk_h, tr_i);
}

fn unlink_h3_stream_node(slot: H3EdgeSlot&, prev_idx: i64, target_idx: i64) {
    guard target_idx >= 0 && target_idx < g_h3_edge_streams.len else { return; }
    let next_id = g_h3_edge_streams[target_idx].value.next_stream;
    if prev_idx >= 0 && prev_idx < g_h3_edge_streams.len {
        g_h3_edge_streams[prev_idx].value.next_stream = next_id;
    } else {
        slot.stream_head = next_id;
    }
    slot.stream_count = goose_core::sub_sat_i64(slot.stream_count, 1);
    free_h3_stream_slot(target_idx);
}

fn reap_oldest_finished_stream(slot_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var prev: i64 = -1;
    var curr = slot.stream_head;
    var target_prev: i64 = -1;
    var target:      i64 = -1;
    for _ in g_h3_edge_streams.len {
        guard curr >= 0 && curr < g_h3_edge_streams.len else { break; }
        let cur_st .= g_h3_edge_streams[curr].value;
        if cur_st.finished || cur_st.errored {
            target_prev = prev;
            target = curr;
        }
        prev = curr;
        curr = cur_st.next_stream;
    }
    guard target >= 0 && target < g_h3_edge_streams.len else { return false; }
    let target_sid = g_h3_edge_streams[target].value.stream_id;
    unlink_h3_stream_node(slot, target_prev, target);
    return record_reset_bidi_stream(slot, target_sid);
}

fn find_h3_stream(slot_idx: i64, stream_id: u64) -> i64 {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return -1; }
    var curr = g_h3_edge_slots[slot_idx].value.stream_head;
    for _ in g_h3_edge_streams.len {
        guard curr >= 0 && curr < g_h3_edge_streams.len else { break; }
        if g_h3_edge_streams[curr].value.stream_id == stream_id {
            return curr;
        }
        curr = g_h3_edge_streams[curr].value.next_stream;
    }
    return -1;
}

fn has_active_h3_stream(slot: const H3EdgeSlot&, stream_id: u64) -> bool {
    var curr = slot.stream_head;
    for _ in g_h3_edge_streams.len {
        guard curr >= 0 && curr < g_h3_edge_streams.len else { break; }
        if g_h3_edge_streams[curr].value.stream_id == stream_id {
            return true;
        }
        curr = g_h3_edge_streams[curr].value.next_stream;
    }
    return false;
}

fn lowest_active_h3_stream_id(slot: const H3EdgeSlot&) -> u64, bool {
    var curr = slot.stream_head;
    guard curr >= 0 && curr < g_h3_edge_streams.len else { return 0, false; }
    var min_id = g_h3_edge_streams[curr].value.stream_id;
    curr = g_h3_edge_streams[curr].value.next_stream;
    for _ in g_h3_edge_streams.len {
        guard curr >= 0 && curr < g_h3_edge_streams.len else { break; }
        let sid = g_h3_edge_streams[curr].value.stream_id;
        if sid < min_id {
            min_id = sid;
        }
        curr = g_h3_edge_streams[curr].value.next_stream;
    }
    return min_id, true;
}

fn find_reset_bidi_id_idx(slot: const H3EdgeSlot&, stream_id: u64) -> i64 {
    for i in 0..slot.reset_bidi_ids.len {
        if slot.reset_bidi_ids[i] == stream_id {
            return i;
        }
    }
    return -1;
}

fn is_reset_bidi_stream(slot: const H3EdgeSlot&, stream_id: u64) -> bool {
    if has_active_h3_stream(slot, stream_id) {
        return false;
    }
    if slot.has_reset_bidi_floor && stream_id <= slot.reset_bidi_floor {
        return true;
    }
    return find_reset_bidi_id_idx(slot, stream_id) >= 0;
}

fn advance_reset_bidi_floor(slot: H3EdgeSlot&) {
    let min_active, has_active = lowest_active_h3_stream_id(slot);
    let max_floor = rfc::QUIC_VARINT_MAX - 4;
    loop {
        if slot.has_reset_bidi_floor && slot.reset_bidi_floor > max_floor {
            return;
        }
        let next_ord = if slot.has_reset_bidi_floor { slot.reset_bidi_floor + 4 } else { 0 };
        if has_active && next_ord >= min_active {
            return;
        }
        let idx = find_reset_bidi_id_idx(slot, next_ord);
        let rlen = slot.reset_bidi_ids.len;
        if idx < 0 || idx >= rlen {
            return;
        }
        let last = rlen - 1;
        if idx < last {
            slot.reset_bidi_ids[idx] = slot.reset_bidi_ids[last];
        }
        slot.reset_bidi_ids.resize(last);
        slot.reset_bidi_floor = next_ord;
        slot.has_reset_bidi_floor = true;
    }
}

fn record_reset_bidi_stream(slot: H3EdgeSlot&, stream_id: u64) -> bool {
    if is_reset_bidi_stream(slot, stream_id) {
        return true;
    }
    let min_active, has_active = lowest_active_h3_stream_id(slot);
    let can_advance = !slot.has_reset_bidi_floor
        || slot.reset_bidi_floor <= goose_core::sub_sat_u64(rfc::QUIC_VARINT_MAX, 4);
    let next_ord = if slot.has_reset_bidi_floor { goose_core::add_sat_u64(slot.reset_bidi_floor, 4) } else { 0 };
    if can_advance && stream_id == next_ord && (!has_active || stream_id < min_active) {
        slot.reset_bidi_floor = stream_id;
        slot.has_reset_bidi_floor = true;
        advance_reset_bidi_floor(slot);
        return true;
    }
    if slot.reset_bidi_ids.try_push(stream_id) {
        advance_reset_bidi_floor(slot);
        return true;
    }
    advance_reset_bidi_floor(slot);
    return slot.reset_bidi_ids.try_push(stream_id);
}

fn find_or_create_h3_stream(slot_idx: i64, stream_id: u64) -> i64, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return -1, false; }
    let existing = find_h3_stream(slot_idx, stream_id);
    if existing >= 0 {
        return existing, false;
    }
    if g_h3_edge_slots[slot_idx].value.stream_count >= H3_EDGE_MAX_RETAINED_STREAMS {
        guard reap_oldest_finished_stream(slot_idx) else {
            return -1, false;
        }
    }
    guard slot_idx < g_h3_edge_slots.len else { return -1, false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if slot.stream_count >= H3_EDGE_MAX_RETAINED_STREAMS {
        return -1, false;
    }
    let init_st = H3EdgeStreamSlot { stream_id: stream_id, next_stream: slot.stream_head, .. };
    let st_h, ok = core::nest_arena_acquire(g_h3_edge_streams, g_h3_edge_streams_fs, 0, init_st);
    guard ok && st_h.slot_idx >= 0 && st_h.slot_idx < g_h3_edge_streams.len else { return -1, false; }
    slot.stream_head = st_h.slot_idx;
    slot.stream_count = goose_core::add_sat_i64(slot.stream_count, 1);
    return st_h.slot_idx, true;
}

// Reclaims HTTP/3 edge arena backing storage for empty non-event-view pools down to `min_keep`
// while preserving `next_gen` for ABA safety. `g_h3_edge_chunks` and `g_h3_edge_hdr_bufs` keep
// their arena backing because callers may hold event slices across close (§5.1).
fn h3_edge_trim_pools_keep(min_keep: i64) -> bool {
    var trimmed = false;
    if g_h3_edge_slots_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_slots, g_h3_edge_slots_fs, min_keep) > 0 {
            trimmed = true;
        }
        zero_clear(g_h3_edge_replay_scratch);
        zero_clear(g_h3_edge_cookie_scratch);
        zero_clear(g_h3_resp_qpack_scratch);
        zero_clear(g_h3_resp_fields_scratch);
    }
    if g_h3_edge_streams_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_streams, g_h3_edge_streams_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h3_edge_events_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_events, g_h3_edge_events_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h3_edge_hdr_accums_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_hdr_accums, g_h3_edge_hdr_accums_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h3_edge_ignored_uni_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_ignored_uni, g_h3_edge_ignored_uni_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h3_edge_uni_bufs_fs.live_count == 0 {
        if core::nest_arena_trim(g_h3_edge_uni_bufs, g_h3_edge_uni_bufs_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    return trimmed;
}

// Reclaims all empty HTTP/3 edge arena backing storage down to 0 slots while preserving `next_gen`.
fn h3_edge_trim_pools() -> bool {
    return h3_edge_trim_pools_keep(0);
}

// Opens a new streaming HTTP/3 server edge session.
fn h3_edge_open() -> H3EdgeSession {
    let h, ok = core::nest_arena_acquire_with(g_h3_edge_slots, g_h3_edge_slots_fs, 0) { s =>
        reset_h3_edge_slot_inplace(s);
    };
    if !ok || h.slot_idx < 0 || h.slot_idx >= g_h3_edge_slots.len {
        return H3EdgeSession { slot_idx: -1, generation: 0 };
    }
    return H3EdgeSession { slot_idx: h.slot_idx, generation: h.generation };
}

inline fn normalize_h3_host_slice(raw: const u8[:]) -> const u8[:] {
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 else { return ""; }
    var host_only = trimmed;
    if trimmed[0] == '[' {
        let close_b = trimmed.index_of_byte(']');
        if close_b > 0 && close_b < trimmed.len {
            host_only = trimmed[..close_b + 1];
        }
    } else {
        let col = trimmed.last_index_of_byte(':');
        if col > 0 && col < trimmed.len {
            host_only = trimmed[..col];
        }
    }
    return if host_only.len > 1 && host_only[host_only.len - 1] == '.' {
        host_only[..^1]
    } else {
        host_only
    };
}

// Records the negotiated TLS SNI hostname on an HTTP/3 edge session.
fn h3_edge_set_tls_sni(sess: H3EdgeSession&, tls_sni: const u8[:]) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let norm = normalize_h3_host_slice(tls_sni);
    let slot .= g_h3_edge_slots[slot_idx].value;
    slot.tls_sni.clear();
    guard norm.len == 0 || slot.tls_sni.try_set(norm) else { return false; }
    return true;
}

// Checks whether decoded `:authority` or `host` conflicts with `sess.tls_sni`.
// Returns `421` if misdirected, `0` if valid.
fn h3_edge_validate_authority_sni(sess: const H3EdgeSession&, headers: const http::HeaderView&) -> i32 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok else { return rfc::STATUS_BAD_REQUEST; }
    let slots = g_h3_edge_slots[..];
    guard slot_idx >= 0 && slot_idx < slots.len else { return rfc::STATUS_BAD_REQUEST; }
    let slot = &slots[slot_idx].value;
    let sni_host = normalize_h3_host_slice(slot.tls_sni[..]);
    guard sni_host.len > 0 else { return 0; }
    var auth_val: const u8[:] = headers.raw[..0];
    var host_val: const u8[:] = headers.raw[..0];
    for &ent in headers.entries {
        let k = http::resolve_entry_name_buf(headers.raw, "", ent);
        if k == ":authority" {
            auth_val = http::resolve_entry_value_buf(headers.raw, "", ent);
        } else if k == "host" {
            host_val = http::resolve_entry_value_buf(headers.raw, "", ent);
        }
    }
    let eff = if auth_val.len > 0 { auth_val } else { host_val };
    let auth_host = normalize_h3_host_slice(eff);
    guard auth_host.len > 0 && auth_host.eq_ascii_fold(sni_host) else {
        return rfc::STATUS_MISDIRECTED_REQUEST;
    }
    return 0;
}

fn free_h3_ignored_uni_node(idx: i64) {
    guard idx >= 0 && idx < g_h3_edge_ignored_uni.len else { return; }
    let ns .= g_h3_edge_ignored_uni[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release(g_h3_edge_ignored_uni[..], g_h3_edge_ignored_uni_fs, h);
}

fn clear_ignored_uni_streams(slot: H3EdgeSlot&) {
    var curr = slot.ignored_uni_head;
    for _ in g_h3_edge_ignored_uni.len {
        guard curr >= 0 && curr < g_h3_edge_ignored_uni.len else { break; }
        let next_node = g_h3_edge_ignored_uni[curr].value.next_idx;
        free_h3_ignored_uni_node(curr);
        curr = next_node;
    }
    slot.ignored_uni_head = -1;
    slot.ignored_uni_count = 0;
}

// Closes an HTTP/3 edge session and reclaims its state idempotently.
fn h3_edge_close(sess: H3EdgeSession&) {
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    sess.slot_idx = -1;
    sess.generation = 0;
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var st = slot.stream_head;
    for _ in g_h3_edge_streams.len {
        guard st >= 0 && st < g_h3_edge_streams.len else { break; }
        let next_st = g_h3_edge_streams[st].value.next_stream;
        free_h3_stream_slot(st);
        st = next_st;
    }
    var ev_h, has_ev = core::nest_fifo_pop(g_h3_edge_events[..], slot.ev_fifo);
    while has_ev {
        free_h3_event_node(ev_h.slot_idx);
        ev_h, has_ev = core::nest_fifo_pop(g_h3_edge_events[..], slot.ev_fifo);
    }
    clear_ignored_uni_streams(slot);
    let ok_rel = core::nest_release_with(g_h3_edge_slots[..], g_h3_edge_slots_fs, h) { v =>
        wipe_h3_edge_slot_secrets(v);
        v.qpack_dec_table.entries.clear();
        v.qpack_dec_table.unacked_sections.clear();
        v.qpack_dec_table.arena_write_pos = 0;
        v.qpack_enc_table.entries.clear();
        v.qpack_enc_table.unacked_sections.clear();
        v.qpack_enc_table.arena_write_pos = 0;
        v.tls_sni.clear();
    };
    guard ok_rel else { return; }
    if g_h3_edge_slots_fs.live_count == 0 {
        let _ = h3_edge_trim_pools_keep(1);
    }
}

fn is_ignored_uni_stream(slot: const H3EdgeSlot&, stream_id: u64) -> bool {
    var curr = slot.ignored_uni_head;
    for _ in g_h3_edge_ignored_uni.len {
        guard curr >= 0 && curr < g_h3_edge_ignored_uni.len else { break; }
        if g_h3_edge_ignored_uni[curr].value.stream_id == stream_id {
            return true;
        }
        curr = g_h3_edge_ignored_uni[curr].value.next_idx;
    }
    return false;
}

fn add_ignored_uni_stream(slot: H3EdgeSlot&, stream_id: u64) -> bool {
    guard slot.ignored_uni_count < H3_EDGE_MAX_IGNORED_UNI else { return false; }
    let init = H3EdgeIgnoredUni { next_idx: slot.ignored_uni_head, stream_id: stream_id };
    let node_h, ok = core::nest_arena_acquire(
        g_h3_edge_ignored_uni, g_h3_edge_ignored_uni_fs, 0, init,
    );
    guard ok && node_h.slot_idx >= 0 && node_h.slot_idx < g_h3_edge_ignored_uni.len else { return false; }
    slot.ignored_uni_head = node_h.slot_idx;
    slot.ignored_uni_count = goose_core::add_sat_i64(slot.ignored_uni_count, 1);
    return true;
}

fn remove_ignored_uni_stream(slot: H3EdgeSlot&, stream_id: u64) {
    var prev: i64 = -1;
    var curr = slot.ignored_uni_head;
    for _ in g_h3_edge_ignored_uni.len {
        guard curr >= 0 && curr < g_h3_edge_ignored_uni.len else { break; }
        let next_node = g_h3_edge_ignored_uni[curr].value.next_idx;
        if g_h3_edge_ignored_uni[curr].value.stream_id == stream_id {
            if prev < 0 {
                slot.ignored_uni_head = next_node;
            } else if prev < g_h3_edge_ignored_uni.len {
                g_h3_edge_ignored_uni[prev].value.next_idx = next_node;
            }
            free_h3_ignored_uni_node(curr);
            slot.ignored_uni_count = max(slot.ignored_uni_count - 1, 0);
            return;
        }
        prev = curr;
        curr = next_node;
    }
}

fn find_pending_uni_idx(slot: const H3EdgeSlot&, stream_id: u64) -> i64 {
    for i in 0..slot.uni_pending.len {
        if slot.uni_pending[i].in_use && slot.uni_pending[i].stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn alloc_pending_uni_idx(slot: H3EdgeSlot&, stream_id: u64) -> i64, bool {
    for &p, i in slot.uni_pending {
        if !p.in_use {
            p.in_use = true;
            p.stream_id = stream_id;
            p.buf.clear();
            return i, true;
        }
    }
    if slot.uni_pending.len >= H3_EDGE_MAX_UNI_PENDING {
        return -1, false;
    }
    let idx = slot.uni_pending.len;
    guard slot.uni_pending.try_push(H3EdgeUniPending { in_use: true, stream_id: stream_id }) else {
        return -1, false;
    };
    return idx, true;
}

fn varint_encoded_len(first_byte: u8) -> i64 {
    let shift = (first_byte >> 6) & 0x03;
    return 1 << shift;
}

fn update_h3_empty_streak(streak: u32&, payload_len: u64) -> bool {
    if payload_len == 0 {
        streak = goose_core::add_sat_u32(streak, 1);
        return streak <= h3_internal::MAX_H3_EMPTY_FRAME_STREAK;
    }
    streak = 0;
    return true;
}

fn current_h3_edge_ms() -> u64 {
    let dur = core::Duration { nanos: max(0, core::sim_now_ns()) };
    return max(0, dur.as_millis()) as u64;
}

fn check_h3_tiny_data_budget(slot: H3EdgeSlot&, payload_len: u64, is_final_frame: bool) -> bool {
    guard !is_final_frame && payload_len < H3_EDGE_TINY_DATA_THRESHOLD else { return true; }
    return core::token_bucket_consume(slot.tiny_data_limiter, current_h3_edge_ms());
}

// Begins decoding a uni stream type varint from `data[pos..]`, buffering partial bytes.
// Advances `pos` past consumed bytes.
//
// Example:
//   data = "\x00...", pos = 0, end_flag = Open
//   returns: stream_type = 0, resolved = true, ok = true, pos = 1
fn start_uni_stream_type(
    slot:      H3EdgeSlot&,
    stream_id: u64,
    data:      const u8[:],
    pos:       i64&,
    end_flag:  H3EdgeEndFlag,
) -> u64, bool, bool {
    let cur = pos;
    guard cur >= 0 && cur < data.len else {
        return 0, false, cur == data.len;
    }
    let avail = data.len - cur;
    let need = varint_encoded_len(data[cur]);
    if avail >= need {
        let stype, next_off, ok = rfc::decode_varint(data, cur as u64);
        if !ok {
            return 0, false, false;
        }
        pos = next_off as i64;
        return stype, true, true;
    }
    if end_flag == H3EdgeEndFlag.Fin {
        return 0, false, false;
    }
    let new_idx, alloc_ok = alloc_pending_uni_idx(slot, stream_id);
    guard alloc_ok && new_idx >= 0 && new_idx < slot.uni_pending.len else {
        return 0, false, false;
    }
    let pend_slot .= slot.uni_pending[new_idx];
    guard pend_slot.buf.try_append(data[cur..]) else {
        return 0, false, false;
    };
    pos = data.len;
    return 0, false, true;
}

// Completes a buffered uni stream type varint from incoming bytes.
// Advances `pos` past consumed bytes.
//
// Example:
//   pend.buf = "\x40", data = "\x21rest", pos = 0
//   returns: stream_type = 0x21, resolved = true, ok = true, pos = 1
fn continue_pending_uni_type(
    slot:     H3EdgeSlot&,
    p_idx:    i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> u64, bool, bool {
    var cur = pos;
    guard p_idx >= 0 && p_idx < slot.uni_pending.len && cur >= 0 && cur <= data.len else {
        return 0, false, false;
    }
    let pend .= slot.uni_pending[p_idx];
    if pend.buf.len == 0 && cur < data.len {
        guard pend.buf.try_push(data[cur]) else { return 0, false, false; };
        cur += 1;
        pos = cur;
    }
    guard pend.buf.len > 0 && cur >= 0 && cur <= data.len else { return 0, false, false; }
    let need = varint_encoded_len(pend.buf[0]);
    let rem_need = goose_core::sub_sat_i64(need, pend.buf.len);
    let avail = data.len - cur;
    let take = min(rem_need, avail);
    if take > 0 {
        let end_i = cur + take;
        guard end_i >= cur && end_i <= data.len && pend.buf.try_append(data[cur..end_i]) else {
            return 0, false, false;
        };
        pos = end_i;
    }
    if pend.buf.len < need {
        return 0, false, end_flag != H3EdgeEndFlag.Fin;
    }
    let stype, _, ok = rfc::decode_varint(pend.buf[..], 0);
    pend.in_use = false;
    pend.buf.clear();
    return stype, ok, ok;
}

// Decodes a uni stream type varint, buffering partial bytes across QUIC reads.
// Advances `pos` past any consumed type bytes on completion.
//
// Example:
//   data = "\x00...", pos = 0, end_flag = Open
//   returns: stream_type = 0, resolved = true, ok = true, pos = 1
fn decode_uni_stream_type_step(
    slot_idx:  i64,
    stream_id: u64,
    data:      const u8[:],
    pos:       i64&,
    end_flag:  H3EdgeEndFlag,
) -> u64, bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0, false, false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let p_idx = find_pending_uni_idx(slot, stream_id);
    if p_idx < 0 {
        return start_uni_stream_type(slot, stream_id, data, pos, end_flag);
    }
    return continue_pending_uni_type(slot, p_idx, data, pos, end_flag);
}

// Reads or buffers a variable-length HTTP/3 frame header across QUIC chunks.
// Advances `pos` past newly consumed header bytes.
//
// Example:
//   data = "\x00\x05hello", pos = 0
//   returns: H3HdrReadState.Ready, out_hdr = { DATA, 5, 2 }, pos = 2
fn read_varint_frame_hdr_step(
    hdr_buf: u8[..16]&,
    data:    const u8[:],
    pos:     i64&,
    out_hdr: FrameHeader&,
) -> H3HdrReadState {
    let cur = pos;
    guard cur >= 0 && cur <= data.len else { return H3HdrReadState.Error; }
    if hdr_buf.len == 0 {
        let hdr, ok = parse_frame_header(data, cur as u64);
        if ok {
            out_hdr = hdr;
            pos = goose_core::add_sat_i64(cur, hdr.header_len as i64);
            return H3HdrReadState.Ready;
        }
        let avail = data.len - cur;
        if avail >= H3_EDGE_VARINT_MAX_HEADER_BYTES {
            return H3HdrReadState.Error;
        }
        guard hdr_buf.try_append(data[cur..]) else {
            return H3HdrReadState.Error;
        };
        pos = data.len;
        return H3HdrReadState.NeedMore;
    }
    let old_len = hdr_buf.len;
    let max_room = goose_core::sub_sat_i64(H3_EDGE_VARINT_MAX_HEADER_BYTES, old_len);
    let avail = data.len - cur;
    let room = min(max_room, avail);
    if room > 0 {
        let end_i = cur + room;
        guard end_i >= cur && end_i <= data.len && hdr_buf.try_append(data[cur..end_i]) else {
            return H3HdrReadState.Error;
        };
    }
    let hdr, ok = parse_frame_header(hdr_buf[..], 0);
    if !ok {
        if hdr_buf.len >= H3_EDGE_VARINT_MAX_HEADER_BYTES {
            return H3HdrReadState.Error;
        }
        pos = goose_core::add_sat_i64(cur, room);
        return H3HdrReadState.NeedMore;
    }
    out_hdr = hdr;
    let delta = goose_core::sub_sat_i64(hdr.header_len as i64, old_len);
    pos = goose_core::add_sat_i64(cur, delta);
    hdr_buf.clear();
    return H3HdrReadState.Ready;
}

fn apply_h3_priority_update_ctrl(slot_idx: i64, frame_type: u64, payload: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST {
        let elem_id, _, ok_id = rfc::decode_varint(payload, 0);
        if !ok_id {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
        }
        // RFC 9218 Section 7.2: HTTP/3 PRIORITY_UPDATE Frame - Element ID MUST be client bidi stream.
        if (elem_id & 0x03) != 0 {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_ID_ERROR);
        }
        let _, _, ok = parse_priority_update_request(payload);
        if !ok {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        return true;
    }
    if frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_PUSH {
        let _, _, ok = parse_priority_update_push(payload);
        if !ok {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        // Edge server has no push-promise API, so no push ID can be promised.
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_ID_ERROR);
    }
    return true;
}

fn apply_h3_ctrl_push_or_prio(slot_idx: i64, frame_type: u64, payload: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if frame_type == rfc::H3_FRAME_CANCEL_PUSH {
        let _, ok = parse_cancel_push(payload);
        if !ok {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
        }
        // Edge server has no push-promise API, so no push ID can be promised.
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_ID_ERROR);
    }
    if frame_type == rfc::H3_FRAME_MAX_PUSH_ID {
        let max_id, ok = parse_max_push_id(payload);
        if !ok {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
        }
        if slot.has_max_push_id && max_id < slot.max_push_id {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_ID_ERROR);
        }
        slot.has_max_push_id = true;
        slot.max_push_id = max_id;
        return true;
    }
    return apply_h3_priority_update_ctrl(slot_idx, frame_type, payload);
}

fn apply_h3_goaway_frame(slot_idx: i64, payload: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    // RFC 9114 Section 7.2.6: GOAWAY - Subsequent GOAWAY MUST NOT carry a larger ID.
    let gid, ok = parse_goaway_frame(payload);
    if !ok {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if slot.peer_goaway_seen && gid > slot.peer_goaway_id {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_ID_ERROR);
    }
    slot.peer_goaway_seen = true;
    slot.peer_goaway_id = gid;
    guard enqueue_h3_event(slot_idx, H3EdgeEventKind.GoAway, gid, -1, -1, false, 0) else {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return true;
}

// Validates and completes one decoded control stream frame on a server session.
// RFC 9114 Section 6.2.1: Control Streams - First frame MUST be SETTINGS; duplicates fail.
fn apply_h3_control_frame(slot_idx: i64, frame_type: u64, payload: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.peer_settings_received && frame_type != rfc::H3_FRAME_SETTINGS {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_MISSING_SETTINGS);
    }
    if frame_type == rfc::H3_FRAME_SETTINGS {
        if slot.peer_settings_received {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
        }
        let settings, err = parse_settings_frame(payload);
        if err != rfc::H3_ERR_NO_ERROR {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, err);
        }
        slot.peer_settings = settings;
        slot.peer_settings_received = true;
        slot.qpack_enc_table.max_blocked = min(settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
        maybe_activate_edge_qpack_enc(slot);
        return true;
    }
    if frame_type == rfc::H3_FRAME_GOAWAY {
        return apply_h3_goaway_frame(slot_idx, payload);
    }
    return apply_h3_ctrl_push_or_prio(slot_idx, frame_type, payload);
}

fn is_known_h3_ctrl_frame(frame_type: u64) -> bool {
    return frame_type == rfc::H3_FRAME_SETTINGS
        || frame_type == rfc::H3_FRAME_GOAWAY
        || frame_type == rfc::H3_FRAME_CANCEL_PUSH
        || frame_type == rfc::H3_FRAME_MAX_PUSH_ID
        || frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST
        || frame_type == rfc::H3_FRAME_PRIORITY_UPDATE_PUSH;
}

fn start_ctrl_frame_payload(slot_idx: i64, hdr: const FrameHeader&) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    slot.ctrl_frame_type = hdr.frame_type;
    slot.ctrl_remaining = hdr.payload_len;
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    if ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_idx].value.ctrl_payload_buf.clear();
    }
    if !is_known_h3_ctrl_frame(hdr.frame_type) {
        slot.ctrl_glitch_count = min(slot.ctrl_glitch_count, 0xFFFFFFFE) + 1;
        guard slot.ctrl_glitch_count <= 256 else {
            return emit_h3_protocol_error(
                slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_EXCESSIVE_LOAD,
            );
        }
        if hdr.payload_len > 0 {
            slot.ctrl_stage = H3EdgeCtrlStage.SkipUnknownPayload;
        } else {
            slot.ctrl_stage = H3EdgeCtrlStage.ReadHeader;
        }
        return true;
    }
    guard hdr.payload_len <= H3_EDGE_CTRL_BUF_CAP else {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if hdr.payload_len == 0 {
        return apply_h3_control_frame(slot_idx, hdr.frame_type, "");
    }
    slot.ctrl_stage = H3EdgeCtrlStage.ReadPayload;
    return true;
}

// Parses one control frame header from buffered/new bytes and transitions control stage.
// Advances `pos` past any consumed frame header bytes.
//
// Example:
//   data = "\x04\x00", pos = 0
//   returns: ok = true, ctrl_stage = ReadHeader, peer_settings_received = true
fn parse_ctrl_frame_header_step(slot_idx: i64, data: const u8[:], pos: i64&) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var hdr = FrameHeader { .. };
    let rstate = read_varint_frame_hdr_step(slot.ctrl_hdr_buf, data, pos, hdr);
    if rstate == H3HdrReadState.Error {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if rstate == H3HdrReadState.NeedMore {
        return true;
    }
    if !rfc::is_allowed_on_control_stream(hdr.frame_type) {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if !update_h3_empty_streak(slot.ctrl_empty_streak, hdr.payload_len) {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    if !slot.peer_settings_received && hdr.frame_type != rfc::H3_FRAME_SETTINGS {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_MISSING_SETTINGS);
    }
    if hdr.frame_type == rfc::H3_FRAME_SETTINGS && hdr.payload_len > H3_EDGE_MAX_SETTINGS_PAYLOAD {
        return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return start_ctrl_frame_payload(slot_idx, hdr);
}

// Consumes one chunk of control-frame payload or unknown-frame bytes.
// Advances `pos` past consumed payload bytes.
//
// Example:
//   ctrl_stage = ReadPayload, ctrl_remaining = 4, data = "abcd"
//   returns: ok = true, pos = 4, ctrl_stage = ReadHeader
fn step_ctrl_payload_bytes(slot_idx: i64, data: const u8[:], pos: i64&) -> bool {
    let cur = pos;
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && cur >= 0 && cur <= data.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let avail = (data.len - cur) as u64;
    let take = min(slot.ctrl_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= data.len else { return false; }
    let skip_only = slot.ctrl_stage == H3EdgeCtrlStage.SkipUnknownPayload;
    if !skip_only {
        let ub_idx = ensure_h3_uni_bufs(slot);
        guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len &&
              g_h3_edge_uni_bufs[ub_idx].value.ctrl_payload_buf.try_append(data[cur..next_pos]) else {
            return emit_h3_protocol_error(slot_idx, slot.peer_ctrl_stream_id, rfc::H3_ERR_FRAME_ERROR);
        };
    }
    pos = next_pos;
    slot.ctrl_remaining = goose_core::sub_sat_u64(slot.ctrl_remaining, take as u64);
    if slot.ctrl_remaining > 0 {
        return true;
    }
    slot.ctrl_stage = H3EdgeCtrlStage.ReadHeader;
    if skip_only {
        return true;
    }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
    let ctrl_ft = slot.ctrl_frame_type;
    let ctrl_buf .= g_h3_edge_uni_bufs[ub_idx].value.ctrl_payload_buf;
    guard apply_h3_control_frame(slot_idx, ctrl_ft, ctrl_buf[..]) else {
        return false;
    };
    let ub_post = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_post >= 0 && ub_post < g_h3_edge_uni_bufs.len else { return true; }
    g_h3_edge_uni_bufs[ub_post].value.ctrl_payload_buf.clear();
    return true;
}

fn feed_h3_control_bytes(slot_idx: i64, data: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    var pos: i64 = 0;
    for _ in data.len {
        if pos >= data.len { break; }
        guard slot_idx < g_h3_edge_slots.len else { return false; }
        if g_h3_edge_slots[slot_idx].value.ctrl_stage == H3EdgeCtrlStage.ReadHeader {
            guard parse_ctrl_frame_header_step(slot_idx, data, pos) else { return false; };
            continue;
        }
        guard step_ctrl_payload_bytes(slot_idx, data, pos) else { return false; };
    }
    return true;
}
