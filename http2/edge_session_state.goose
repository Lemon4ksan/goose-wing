// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/2 edge session slot, arena, and pool lifecycle helpers.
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
import .edge_session_frames;
import .edge_session_ingress;
import .edge_session_outbound;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Slot & Arena Lifecycle Helpers --------------------------------------

inline fn zero_clear_h2<B>(buf: B&) {
    if buf.len > 0 { core::secure_zeroize_slice(buf[..]); }
    buf.clear();
}

fn lookup_live_edge_slot_idx(sess: const H2EdgeSession&) -> i64 {
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    return core::nest_lookup(g_h2_edge_slots[..], h);
}

fn ensure_edge_wire_out(slot: H2EdgeSlot&) -> i64 {
    let cur = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
    if cur >= 0 { return cur; }
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_wire_outs, g_h2_edge_wire_outs_fs, MAX_H2_EDGE_SLOTS as i32,
    ) { v =>
        v.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_wire_outs.len else { return -1; }
    slot.wire_out_h = h;
    return idx;
}

fn release_edge_wire_out(slot: H2EdgeSlot&) {
    let h = slot.wire_out_h;
    slot.wire_out_h = core::NestHandle { .. };
    let _ = core::nest_release_with(g_h2_edge_wire_outs[..], g_h2_edge_wire_outs_fs, h) { v =>
        zero_clear_h2(v.buf);
    };
}

inline fn edge_wire_out_len(slot: const H2EdgeSlot&) -> i64 {
    let idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
    guard idx >= 0 && idx < g_h2_edge_wire_outs.len else { return 0; }
    return g_h2_edge_wire_outs[idx].value.buf.len;
}

fn ensure_edge_wire_in(slot: H2EdgeSlot&) -> i64 {
    let cur = core::nest_lookup(g_h2_edge_wire_ins[..], slot.wire_in_h);
    if cur >= 0 { return cur; }
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_wire_ins, g_h2_edge_wire_ins_fs, MAX_H2_EDGE_SLOTS as i32,
    ) { v =>
        v.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_wire_ins.len else { return -1; }
    slot.wire_in_h = h;
    return idx;
}

fn release_edge_wire_in(slot: H2EdgeSlot&) {
    let h = slot.wire_in_h;
    slot.wire_in_h = core::NestHandle { .. };
    let _ = core::nest_release_with(g_h2_edge_wire_ins[..], g_h2_edge_wire_ins_fs, h) { v =>
        zero_clear_h2(v.buf);
    };
}

inline fn edge_wire_in_len(slot: const H2EdgeSlot&) -> i64 {
    let idx = core::nest_lookup(g_h2_edge_wire_ins[..], slot.wire_in_h);
    guard idx >= 0 && idx < g_h2_edge_wire_ins.len else { return 0; }
    return g_h2_edge_wire_ins[idx].value.buf.len;
}

fn ensure_edge_hdr_accum(slot: H2EdgeSlot&) -> i64 {
    let cur = core::nest_lookup(g_h2_edge_hdr_accums[..], slot.header_accum_h);
    if cur >= 0 { return cur; }
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_hdr_accums, g_h2_edge_hdr_accums_fs, MAX_H2_EDGE_SLOTS as i32,
    ) { v =>
        v.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_hdr_accums.len else { return -1; }
    slot.header_accum_h = h;
    return idx;
}

fn release_edge_hdr_accum(slot: H2EdgeSlot&) {
    let h = slot.header_accum_h;
    slot.header_accum_h = core::NestHandle { .. };
    let _ = core::nest_release_with(g_h2_edge_hdr_accums[..], g_h2_edge_hdr_accums_fs, h) { v =>
        zero_clear_h2(v.buf);
    };
}

fn alloc_edge_hdr_buf() -> core::NestHandle {
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_hdr_bufs, g_h2_edge_hdr_bufs_fs, H2_EDGE_MAX_GLOBAL_HDR_BUFS as i32,
    ) { hb =>
        hb.entries.clear();
        hb.raw.clear();
    };
    let idx = h.slot_idx;
    if !ok || idx < 0 || idx >= g_h2_edge_hdr_bufs.len {
        return core::NestHandle { slot_idx: -1, generation: 0 };
    }
    return h;
}

fn free_edge_hdr_buf(h: core::NestHandle) {
    let _ = core::nest_release_with(g_h2_edge_hdr_bufs[..], g_h2_edge_hdr_bufs_fs, h) { hb =>
        hb.entries.clear();
        zero_clear_h2(hb.raw);
    };
}

fn free_edge_data_chunk(h: core::NestHandle, zeroize: bool = false) {
    let _ = core::nest_release_with(g_h2_edge_data_chunks[..], g_h2_edge_data_chunks_fs, h) { ch =>
        if zeroize {
            zero_clear_h2(ch.buf);
        } else {
            ch.buf.clear();
        }
    };
}

fn alloc_edge_data_chunk(payload: const u8[:]) -> core::NestHandle {
    guard payload.len <= H2_EDGE_EV_DATA_CAP else { return core::NestHandle { .. }; }
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_data_chunks, g_h2_edge_data_chunks_fs, H2_EDGE_MAX_GLOBAL_CHUNKS as i32,
    ) { ch =>
        ch.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_data_chunks.len else {
        return core::NestHandle { .. };
    }
    let ch .= g_h2_edge_data_chunks[idx].value;
    guard ch.buf.try_set(payload) else {
        free_edge_data_chunk(h, false);
        return core::NestHandle { .. };
    }
    return h;
}

fn free_edge_tx_chunk(h: core::NestHandle) {
    let _ = core::nest_release_with(g_h2_edge_tx_chunks[..], g_h2_edge_tx_chunks_fs, h) { ch =>
        ch.buf.clear();
    };
}

fn alloc_edge_tx_chunk(payload: const u8[:]) -> core::NestHandle {
    guard payload.len > 0 && payload.len <= H2_EDGE_EV_DATA_CAP else { return core::NestHandle { .. }; }
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_tx_chunks, g_h2_edge_tx_chunks_fs, H2_EDGE_MAX_GLOBAL_CHUNKS as i32,
    ) { ch =>
        ch.buf.clear();
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_tx_chunks.len else {
        return core::NestHandle { .. };
    }
    let ch .= g_h2_edge_tx_chunks[idx].value;
    guard ch.buf.try_set(payload) else {
        free_edge_tx_chunk(h);
        return core::NestHandle { .. };
    }
    return h;
}

fn clear_stream_tx_queue(slot: H2EdgeSlot&, s_idx: i32) {
    guard s_idx >= 0 && s_idx < 128 else { return; }
    var dropped: i64 = 0;
    var off = slot.stream_tx_off[s_idx];
    var cur_h, has_ch = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
    while has_ch {
        let ch_idx = cur_h.slot_idx;
        if ch_idx >= 0 && ch_idx < g_h2_edge_tx_chunks.len {
            let blen = g_h2_edge_tx_chunks[ch_idx].value.buf.len;
            if off >= 0 && off < blen {
                let rem = blen - off;
                dropped = if dropped <= goose_core::I64_MAX - rem { dropped + rem } else { goose_core::I64_MAX };
            }
        }
        off = 0;
        free_edge_tx_chunk(cur_h);
        cur_h, has_ch = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
    }
    slot.queued_tx_bytes = goose_core::sub_sat_i64(slot.queued_tx_bytes, dropped);
    slot.stream_tx_off[s_idx] = 0;
    slot.stream_tx_end[s_idx] = false;
}

fn clear_all_tx_queues(slot: H2EdgeSlot&) {
    for s_idx in 128 {
        if slot.stream_tx_fifo[s_idx].head >= 0 || slot.stream_tx_end[s_idx] {
            clear_stream_tx_queue(slot, s_idx as i32);
        }
    }
    slot.queued_tx_bytes = 0;
}

fn alloc_edge_event_node(allow_fatal: bool = false) -> core::NestHandle {
    let limit = if allow_fatal { 0 } else { H2_EDGE_MAX_GLOBAL_EVENTS as i32 };
    let h, ok = core::nest_arena_acquire(
        g_h2_edge_events, g_h2_edge_events_fs, limit, H2EdgeEventNode { .. },
    );
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_h2_edge_events.len else {
        return core::NestHandle { .. };
    }
    return h;
}

fn free_edge_event_node(h: core::NestHandle) {
    let idx = h.slot_idx;
    guard h.generation != 0 && idx >= 0 && idx < g_h2_edge_events.len else { return; }
    let hdr_h = g_h2_edge_events[idx].value.header_h;
    let chk_h = g_h2_edge_events[idx].value.chunk_h;
    guard core::nest_release(g_h2_edge_events[..], g_h2_edge_events_fs, h) else { return; }
    if hdr_h.generation != 0 { free_edge_hdr_buf(hdr_h); }
    if chk_h.generation != 0 { free_edge_data_chunk(chk_h, false); }
}

inline fn clear_slot_ev_hdr(slot: H2EdgeSlot&) {
    let h = slot.ev_hdr_h;
    slot.ev_hdr_h = core::NestHandle { .. };
    if h.generation != 0 {
        free_edge_hdr_buf(h);
    }
}

fn release_staged_edge_data_chunk(slot: H2EdgeSlot&, zeroize: bool = false) {
    let ch_h = slot.ev_data_h;
    slot.ev_data_h = core::NestHandle { .. };
    if ch_h.generation != 0 {
        free_edge_data_chunk(ch_h, zeroize);
    }
}

fn clear_slot_event_queue(slot: H2EdgeSlot&) {
    release_staged_edge_data_chunk(slot, false);
    var cur_h, has_ev = core::nest_fifo_pop(g_h2_edge_events[..], slot.ev_fifo);
    while has_ev {
        free_edge_event_node(cur_h);
        cur_h, has_ev = core::nest_fifo_pop(g_h2_edge_events[..], slot.ev_fifo);
    }
    slot.queued_events = 0;
    slot.queued_data_chunks = 0;
    slot.pending_data_bytes = 0;
}

fn enqueue_edge_event(
    slot:       H2EdgeSlot&,
    kind:       H2EdgeEventKind,
    stream_id:  u32,
    header_h:   core::NestHandle,
    payload:    const u8[:],
    end_stream: bool,
    error_code: u32,
) -> bool {
    let is_fatal = kind == H2EdgeEventKind.ProtocolError;
    if !is_fatal && slot.queued_events >= H2_EDGE_MAX_QUEUED_EVENTS_PER_SESSION {
        free_edge_hdr_buf(header_h);
        return false;
    }
    var chunk_h = core::NestHandle { .. };
    if payload.len > 0 {
        guard slot.queued_data_chunks < H2_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION else {
            free_edge_hdr_buf(header_h);
            return false;
        }
        chunk_h = alloc_edge_data_chunk(payload);
        guard chunk_h.generation != 0 else {
            free_edge_hdr_buf(header_h);
            return false;
        }
    }

    let ev_h = alloc_edge_event_node(is_fatal);
    let ev_idx = ev_h.slot_idx;
    guard ev_h.generation != 0 && ev_idx >= 0 && ev_idx < g_h2_edge_events.len else {
        free_edge_hdr_buf(header_h);
        free_edge_data_chunk(chunk_h, false);
        return false;
    }
    g_h2_edge_events[ev_idx].value = H2EdgeEventNode {
        kind:       kind,
        stream_id:  stream_id,
        header_h:   header_h,
        chunk_h:    chunk_h,
        end_stream: end_stream,
        error_code: error_code,
    };
    let _ = core::nest_fifo_push(g_h2_edge_events[..], slot.ev_fifo, ev_h);
    slot.queued_events = goose_core::add_sat_i64(slot.queued_events, 1);
    if chunk_h.generation != 0 {
        slot.queued_data_chunks = goose_core::add_sat_i64(slot.queued_data_chunks, 1);
        slot.pending_data_bytes = goose_core::add_sat_i64(slot.pending_data_bytes, payload.len);
    }
    return true;
}

fn coalesce_h2_tail_data_chunk(slot: H2EdgeSlot&, stream_id: u32, payload: const u8[:]) -> i64 {
    let tail_idx = slot.ev_fifo.tail as i64;
    guard tail_idx >= 0 && tail_idx < g_h2_edge_events.len && payload.len > 0 else { return 0; }
    let tail .= g_h2_edge_events[tail_idx].value;
    let c_idx = core::nest_lookup(g_h2_edge_data_chunks[..], tail.chunk_h);
    guard tail.kind == H2EdgeEventKind.RequestData
        && tail.stream_id == stream_id
        && c_idx >= 0 && c_idx < g_h2_edge_data_chunks.len else {
        return 0;
    }
    let ch .= g_h2_edge_data_chunks[c_idx].value;
    let free_space = goose_core::sub_sat_i64(ch.buf.cap, ch.buf.len);
    guard free_space > 0 else { return 0; }
    let take = min(free_space, payload.len);
    guard ch.buf.try_append(payload[..take]) else { return 0; }
    slot.pending_data_bytes = goose_core::add_sat_i64(slot.pending_data_bytes, take);
    return take;
}

fn enqueue_edge_request_data(slot: H2EdgeSlot&, stream_id: u32, payload: const u8[:]) -> bool {
    let total = payload.len;
    var off: i64 = 0;
    while off < total {
        let cur_off = off;
        guard cur_off >= 0 && cur_off < payload.len else { break; }
        let coalesced = coalesce_h2_tail_data_chunk(slot, stream_id, payload[cur_off..]);
        if coalesced > 0 && coalesced <= total - cur_off {
            off = cur_off + coalesced;
            continue;
        }
        let take = min(H2_EDGE_EV_DATA_CAP, total - cur_off);
        let next_off = cur_off + take;
        guard next_off >= cur_off && next_off <= payload.len else { return false; }
        let seg = payload[cur_off..next_off];
        let no_hdr = core::NestHandle { .. };
        guard enqueue_edge_event(slot, H2EdgeEventKind.RequestData, stream_id, no_hdr, seg, false, 0) else {
            return false;
        }
        off = next_off;
    }
    return true;
}

// Reclaims HTTP/2 edge arena backing storage for empty non-event-view pools down to `min_keep`
// while preserving `next_gen` for ABA safety. `g_h2_edge_hdr_bufs` and `g_h2_edge_data_chunks`
// keep their arena backing because callers may hold event slices across close (§5.1).
fn h2_edge_trim_pools_keep(min_keep: i64) -> bool {
    var trimmed = false;
    if g_h2_edge_slots_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_slots, g_h2_edge_slots_fs, min_keep) > 0 {
            trimmed = true;
        }
        zero_clear_h2(g_h2_edge_hpack_scratch);
        zero_clear_h2(g_h2_edge_tx_scratch);
    }
    if g_h2_edge_events_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_events, g_h2_edge_events_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h2_edge_tx_chunks_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_tx_chunks, g_h2_edge_tx_chunks_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h2_edge_wire_outs_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_wire_outs, g_h2_edge_wire_outs_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h2_edge_hdr_accums_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_hdr_accums, g_h2_edge_hdr_accums_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    if g_h2_edge_wire_ins_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_edge_wire_ins, g_h2_edge_wire_ins_fs, min_keep) > 0 {
            trimmed = true;
        }
    }
    return trimmed;
}

// Reclaims all empty HTTP/2 edge arena backing storage down to 0 slots while preserving `next_gen`.
fn h2_edge_trim_pools() -> bool {
    return h2_edge_trim_pools_keep(0);
}
