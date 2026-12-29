// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO event-driven HTTP/2 server session with incremental streaming ingress/egress,
// CONTINUATION reassembly, HPACK header codecs, and Rapid Reset defense (RFC 9113, RFC 7541).
// ============================================================================
// Sans-IO HTTP/2 Edge Server Session (http2/server_session.goose)
// ----------------------------------------------------------------------------
//   H2EdgeSession (wire_in 16 KiB, wire_out 144 KiB, pooled 64 KiB header blocks)
//     -> feed bytes -> h2_edge_poll_event{,_spill,_view}
//     -> h2_edge_send_headers{,_spill} (HEADERS + CONTINUATION)
//
// Usage:
//   var ev = http2::H2EdgeEvent { .. };
//   let has_ev = http2::h2_edge_poll_event(sess, ev);
// ============================================================================
namespace wing_http2;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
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

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Session Public Limits & Constants -----------------------------------

const MAX_H2_EDGE_SLOTS:          i64 = 4096;
const H2_EDGE_MAX_STREAMS:        u32 = 128;
const H2_EDGE_WIRE_IN_CAP:        i64 = 16393;  // 9-byte header + 16384-byte default MAX_FRAME_SIZE
const H2_EDGE_WIRE_OUT_CAP:       i64 = 147456; // 144 KiB outbound framing buffer (HEADERS + CONTINUATION + DATA)
const H2_EDGE_EV_DATA_CAP:        i64 = 16384;  // Max single DATA frame payload per RFC 9113 Section 4.2 default
const H2_EDGE_MAX_HEADER_LIST:    u32 = 65535;  // Bounded by http::OverflowArena u16 offsets (RFC 9113 Section 6.5.2)
const H2_EDGE_MAX_HEADER_ENTRIES: i64 = 512;    // Max decoded header entries queued per request/trailer event
const H2_EDGE_MIN_REPLENISH:      i64 = 16384;

const H2_EDGE_MAX_QUEUED_EVENTS_PER_SESSION: i64 = 1024;
const H2_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION: i64 = 128;
const H2_EDGE_MAX_UNPOLLED_REPLENISH_BYTES:  i64 = 131072;
const H2_EDGE_MAX_GLOBAL_EVENTS:             i64 = 65536;
const H2_EDGE_MAX_GLOBAL_CHUNKS:             i64 = 4096;
const H2_EDGE_MAX_GLOBAL_HDR_BUFS:           i64 = 4096;

// ---- Public Streaming Event & Session Handle Types -----------------------

// Kind tag for events delivered by the HTTP/2 server session queue (`H2EdgeEvent` /
// `H2EdgeEventView`). Differs from `http3::H3EdgeEventKind` in field semantics: `GoAway` carries
// the HTTP/2 error code on the wire (H3 sets 0), and `StreamReset` sets `end_stream = false`
// (H3 sets `true`). `ProtocolError` is fatal and bypasses the per-session event queue cap.
// Defaults to `None` when no event is pending.
enum H2EdgeEventKind {
    // No event available (empty poll result or default struct value).
    None,
    // Request headers decoded for `stream_id`; `end_stream` is true if no body frames follow.
    RequestHead,
    // Inbound `DATA` chunk queued for `stream_id`; `data` holds the payload slice.
    RequestData,
    // Stream closed remotely: trailing `HEADERS` (with headers) or `END_STREAM` `DATA` (for a
    // nonempty `DATA` frame with `END_STREAM`, `RequestData` is queued before `RequestEnd`).
    RequestEnd,
    // Peer sent `RST_STREAM` (or server emitted stream reset); `error_code` has H2 code,
    // `end_stream` is false.
    StreamReset,
    // Peer sent `GOAWAY`; `stream_id` holds masked `last_stream_id` and `error_code` holds H2 code.
    GoAway,
    // Fatal connection error; `stream_id` holds `last_peer_stream_id` and `error_code` holds H2 code.
    ProtocolError,
}

struct H2EdgeEvent {
    kind:       H2EdgeEventKind = H2EdgeEventKind.None,
    stream_id:  u32             = 0,
    headers:    http::HeaderMap = http::HeaderMap { .. },
    data:       const u8[:]     = "",
    end_stream: bool            = false,
    error_code: u32             = 0,
}

// Zero-copy streaming event carrying a `http::HeaderView` backed by the session's reusable staging buffers.
struct H2EdgeEventView {
    kind:       H2EdgeEventKind  = H2EdgeEventKind.None,
    stream_id:  u32              = 0,
    headers:    http::HeaderView = http::HeaderView { .. },
    data:       const u8[:]      = "",
    end_stream: bool             = false,
    error_code: u32              = 0,
}

struct H2EdgeSession {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

struct H2Setting {
    id:    u16 = 0,
    value: u32 = 0,
}

// ---- Thread-Local Slot & Event Arena Storage -----------------------------

struct H2EdgeDataChunk {
    buf: u8[..16384] = [],
}

struct H2EdgeHdrBuf {
    entries: http::HeaderEntry[..512] = [],
    raw:     u8[..65536]              = [],
}

struct H2EdgeWireOut {
    buf: u8[..147456] = [],
}

struct H2EdgeHdrAccum {
    buf: u8[..65536] = [],
}

struct H2EdgeWireIn {
    buf: u8[..16393] = [],
}

struct H2EdgeEventNode {
    kind:       H2EdgeEventKind  = H2EdgeEventKind.None,
    stream_id:  u32              = 0,
    header_h:   core::NestHandle = core::NestHandle { .. },
    chunk_h:    core::NestHandle = core::NestHandle { .. },
    end_stream: bool             = false,
    error_code: u32              = 0,
}

struct H2PendingSettingsEntry {
    active:                   bool = false,
    has_max_concurrent:       bool = false,
    max_concurrent:           u32  = 128,
    has_max_frame_size:       bool = false,
    max_frame_size:           u32  = 16384,
    has_max_header_list_size: bool = false,
    max_header_list_size:     u32  = 8192,
    has_initial_window:       bool = false,
    initial_window:           i64  = 65535,
    has_header_table_size:    bool = false,
    header_table_size:        u64  = 4096,
    has_enable_connect:       bool = false,
    enable_connect:           u32  = 1,
    has_no_rfc7540_prio:      bool = false,
    no_rfc7540_prio:          bool = false,
}

struct H2EdgeSlot {
    preface_done:                  bool           = false,
    first_settings_received:       bool           = false,
    conn_failed:                   bool           = false,
    hpack_enc_pending_size_update: bool           = false,
    hpack_enc_pending_min_size:    u64            = rfc::HPACK_DEFAULT_MAX_DYN_SIZE,
    has_peer_max_header_list_size: bool           = false,
    peer_max_concurrent_streams:   u32            = 128,
    peer_max_header_list_size:     u32            = 0,
    queued_control_acks:           u32            = 0,
    refused_cont_stream_id:        u32            = 0,
    refused_cont_frames_cnt:       u32            = 0,
    refused_cont_start_ms:         u64            = 0,
    refused_reject_code:           u32            = rfc::H2_ERR_REFUSED_STREAM,
    hdr_stream_id:                 u32            = 0,
    hdr_end_stream:                bool           = false,
    hdr_is_trailer:                bool           = false,
    hdr_reject_err:                u32            = 0,
    ev_fifo:                       core::NestFifo = core::NestFifo { .. },
    queued_events:                 i64            = 0,
    queued_data_chunks:            i64            = 0,
    pending_data_bytes:            i64            = 0,
    conn:                          Connection     = Connection { .. },
    hpack_enc:                     DynamicTable   = DynamicTable { .. },
    stream_unclaimed_id:           u32[128]       = [0; 128],
    stream_unclaimed_rx:           i64[128]       = [0; 128],
    // Transient framing/staging slabs live in lazy Nest arenas (303,113 B -> 80 B inline).
    wire_in_h:           core::NestHandle            = core::NestHandle { .. },
    wire_out_h:          core::NestHandle            = core::NestHandle { .. },
    header_accum_h:      core::NestHandle            = core::NestHandle { .. },
    ev_hdr_h:            core::NestHandle            = core::NestHandle { .. },
    ev_data_h:           core::NestHandle            = core::NestHandle { .. },
    tls_sni:             u8[..255]                   = [],
    shutdown_error_code: u32                         = 0,
    stream_tx_fifo:      core::NestFifo[128]         = [core::NestFifo { .. }; 128],
    stream_tx_off:       i64[128]                    = [0; 128],
    stream_tx_end:       bool[128]                   = [false; 128],
    queued_tx_bytes:     i64                         = 0,
    pending_settings:    H2PendingSettingsEntry[..8] = [],
}

var g_h2_edge_slots: core::NestSlot<H2EdgeSlot>[>..] = [];
var g_h2_edge_slots_fs = core::NestFreeState { .. };
var g_h2_edge_events: core::NestSlot<H2EdgeEventNode>[>..] = [];
var g_h2_edge_events_fs = core::NestFreeState { .. };
var g_h2_edge_hdr_bufs: core::NestSlot<H2EdgeHdrBuf>[>..] = [];
var g_h2_edge_hdr_bufs_fs = core::NestFreeState { .. };
var g_h2_edge_data_chunks: core::NestSlot<H2EdgeDataChunk>[>..] = [];
var g_h2_edge_data_chunks_fs = core::NestFreeState { .. };
var g_h2_edge_tx_chunks: core::NestSlot<H2EdgeDataChunk>[>..] = [];
var g_h2_edge_tx_chunks_fs = core::NestFreeState { .. };
var g_h2_edge_wire_outs: core::NestSlot<H2EdgeWireOut>[>..] = [];
var g_h2_edge_wire_outs_fs = core::NestFreeState { .. };
var g_h2_edge_hdr_accums: core::NestSlot<H2EdgeHdrAccum>[>..] = [];
var g_h2_edge_hdr_accums_fs = core::NestFreeState { .. };
var g_h2_edge_wire_ins: core::NestSlot<H2EdgeWireIn>[>..] = [];
var g_h2_edge_wire_ins_fs = core::NestFreeState { .. };
var g_h2_edge_hpack_scratch: u8[>..]         = [];
var g_h2_edge_tx_scratch:    u8[>..]         = [];
var g_h2_edge_dec_pseudo:    PseudoHeaders   = PseudoHeaders { .. };
var g_h2_edge_dec_map:       http::HeaderMap = http::HeaderMap { .. };
var g_h2_edge_dec_name:      u8[..256]       = [];
var g_h2_edge_dec_val:       u8[..4096]      = [];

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

// ---- Low-Level Wire Framing Helpers (RFC 9113 Section 4 & Section 6) -----

fn append_edge_frame(
    slot:       H2EdgeSlot&,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
    payload:    const u8[:],
) -> bool {
    let wo_idx = ensure_edge_wire_out(slot);
    guard wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len else { return false; }
    let out .= g_h2_edge_wire_outs[wo_idx].value.buf;
    let needed = goose_core::add_sat_i64(rfc::H2_FRAME_HEADER_LEN, payload.len);
    guard goose_core::sub_sat_i64(out.cap, out.len) >= needed else {
        if out.len == 0 { release_edge_wire_out(slot); }
        return false;
    }
    let mark = out.len;
    var committed = false;
    defer if !committed {
        out.resize(mark);
        if mark == 0 { release_edge_wire_out(slot); }
    };
    let hdr = FrameHeader {
        length:     payload.len as u32,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream_id & 0x7FFFFFFF,
    };
    encode_frame_header_to(hdr, out);
    guard out.len == goose_core::add_sat_i64(mark, rfc::H2_FRAME_HEADER_LEN) else {
        return false;
    }
    if payload.len > 0 {
        guard out.try_append(payload) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Encodes server initial HTTP/2 SETTINGS payload (4 x 6-byte entries).
//
// Example:
//   max_concurrent = 128, init_win = 65535
//   returns: out appends 24 bytes (or 30 bytes if enable_connect_protocol), true
fn encode_edge_settings_payload<B>(
    max_concurrent:          u32,
    init_win:                u32,
    out:                     B&,
    enable_connect_protocol: bool = false,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var p: u8[..30] = [];
    p.append_u16_be(rfc::H2_SETTING_MAX_CONCURRENT_STREAMS);
    p.append_u32_be(max_concurrent);
    p.append_u16_be(rfc::H2_SETTING_INITIAL_WINDOW_SIZE);
    p.append_u32_be(init_win);
    p.append_u16_be(rfc::H2_SETTING_MAX_FRAME_SIZE);
    p.append_u32_be(rfc::H2_DEFAULT_MAX_FRAME_SIZE);
    p.append_u16_be(rfc::H2_SETTING_MAX_HEADER_LIST_SIZE);
    p.append_u32_be(H2_EDGE_MAX_HEADER_LIST);
    if enable_connect_protocol {
        p.append_u16_be(rfc::H2_SETTING_ENABLE_CONNECT_PROTO);
        p.append_u32_be(1);
    }
    guard out.try_append(p[..]) else { return false; }
    committed = true;
    return true;
}

fn emit_initial_conn_window_update(slot: H2EdgeSlot&) {
    let init_w = slot.conn.local_initial_window_size as u64;
    let def_w: u64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    guard init_w > def_w else { return; }
    let inc = goose_core::sub_sat_u64(init_w, def_w);
    if emit_edge_window_update(slot, 0, inc as u32) {
        slot.conn.conn_recv_window = goose_core::add_sat_i64(slot.conn.conn_recv_window, inc as i64);
    }
}

fn emit_server_initial_settings(slot: H2EdgeSlot&) -> bool {
    var payload: u8[..30] = [];
    guard encode_edge_settings_payload(
        slot.conn.max_concurrent_streams,
        slot.conn.local_initial_window_size as u32,
        payload,
        slot.conn.enable_connect_protocol != 0,
    ) else {
        return false;
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_NONE, 0, payload[..]) else {
        return false;
    }
    let _ = slot.pending_settings.try_push(H2PendingSettingsEntry { active: true, .. });
    emit_initial_conn_window_update(slot);
    return true;
}

fn emit_edge_window_update(slot: H2EdgeSlot&, stream_id: u32, increment: u32) -> bool {
    guard increment > 0 && increment <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    var p: u8[..4] = [];
    p.append_u32_be(increment & 0x7FFFFFFF);
    return append_edge_frame(slot, rfc::H2_FRAME_WINDOW_UPDATE, rfc::H2_FLAG_NONE, stream_id, p[..]);
}

fn emit_edge_rst_stream(slot: H2EdgeSlot&, stream_id: u32, error_code: u32) -> bool {
    guard stream_id > 0 else { return false; }
    var p: u8[..4] = [];
    p.append_u32_be(error_code);
    return append_edge_frame(slot, rfc::H2_FRAME_RST_STREAM, rfc::H2_FLAG_NONE, stream_id, p[..]);
}

fn emit_edge_ping(slot: H2EdgeSlot&, opaque_data: u64, ack: bool = false) -> bool {
    var p: u8[..8] = [];
    p.append_u64_be(opaque_data);
    let flags = if ack { rfc::H2_FLAG_ACK } else { rfc::H2_FLAG_NONE };
    return append_edge_frame(slot, rfc::H2_FRAME_PING, flags, 0, p[..]);
}

fn emit_edge_goaway_with_id(slot: H2EdgeSlot&, last_sid: u32, error_code: u32, mark_final: bool) -> bool {
    let clean_id = last_sid & 0x7FFFFFFF;
    var p: u8[..8] = [];
    p.append_u32_be(clean_id);
    p.append_u32_be(error_code);
    guard append_edge_frame(slot, rfc::H2_FRAME_GOAWAY, rfc::H2_FLAG_NONE, 0, p[..]) else {
        return false;
    }
    if mark_final {
        slot.conn.goaway_sent = true;
        slot.conn.goaway_last_stream_id = clean_id;
        slot.conn.goaway_error_code = error_code;
    }
    return true;
}

fn emit_edge_goaway(slot: H2EdgeSlot&, error_code: u32) -> bool {
    return emit_edge_goaway_with_id(slot, slot.conn.last_peer_stream_id, error_code, true);
}

fn fail_edge_connection(slot: H2EdgeSlot&, error_code: u32) -> bool {
    if !slot.conn_failed {
        slot.conn_failed = true;
        slot.conn.continuation_stream_id = 0;
        slot.refused_cont_stream_id = 0;
        clear_all_tx_queues(slot);
        release_edge_hdr_accum(slot);
        let _ = emit_edge_goaway(slot, error_code);
        let no_hdr = core::NestHandle { .. };
        let _ = enqueue_edge_event(
            slot, H2EdgeEventKind.ProtocolError, slot.conn.last_peer_stream_id, no_hdr, "", false, error_code,
        );
    }
    return false;
}

fn reject_edge_stream(slot: H2EdgeSlot&, stream_id: u32, error_code: u32) -> bool {
    let now_ms = current_edge_ms();
    guard core::token_bucket_consume(slot.conn.reset_limiter, now_ms) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let tx_idx, has_tx = find_stream_idx(slot.conn, stream_id);
    if has_tx {
        clear_stream_tx_queue(slot, tx_idx);
    }
    reset_stream(slot.conn, stream_id);
    guard emit_edge_rst_stream(slot, stream_id, error_code) else {
        return fail_edge_connection(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let no_hdr = core::NestHandle { .. };
    guard enqueue_edge_event(slot, H2EdgeEventKind.StreamReset, stream_id, no_hdr, "", false, error_code) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

// ---- HTTP/2 Header & Pseudo-Header Materialization (RFC 9113 Section 8) --

inline fn is_forbidden_h2_field(raw_name: const u8[:]) -> bool {
    return rfc::is_connection_specific_header(raw_name) || raw_name.eq_ascii_fold("te");
}

fn append_edge_hdr_buf_entry(
    out_hb:      H2EdgeHdrBuf&,
    name:        const u8[:],
    val:         const u8[:],
    extra_flags: u8 = 0,
) -> bool {
    let trimmed = val.trim_lws();
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    guard out_hb.entries.len < H2_EDGE_MAX_HEADER_ENTRIES &&
          goose_core::add_sat_i64(out_hb.raw.len, needed) <= http::MAX_OVERFLOW_RAW_BYTES else {
        return false;
    }
    let nb = out_hb.raw.len as u16;
    out_hb.raw.append(name);
    let ne = out_hb.raw.len as u16;
    out_hb.raw.append(trimmed);
    let ve = out_hb.raw.len as u16;
    let ent, _, _ = http::make_header_entry(
        name, trimmed, nb, ne, ne, ve, http::HEADER_SRC_STACK, extra_flags,
    );
    out_hb.entries.push(ent);
    return true;
}

fn copy_decoded_headers_to_hdr_buf_slices(
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_hb:        H2EdgeHdrBuf&,
) -> bool {
    for &e in decoded.entries {
        let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
        let v = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
        guard append_edge_hdr_buf_entry(out_hb, n, v, e.flags & http::HEADER_FLAG_SENSITIVE) else {
            return false;
        }
    }
    for &e in spill_entries {
        let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
        let v = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
        guard append_edge_hdr_buf_entry(out_hb, n, v, e.flags & http::HEADER_FLAG_SENSITIVE) else {
            return false;
        }
    }
    return true;
}

// Builds a pooled `H2EdgeHdrBuf` containing validated HTTP/2 request pseudo-headers followed by regular headers.
//
// Example:
//   pseudo = PseudoHeaders { method: "GET", path: "/", .. }, decoded = HeaderMap { .. }
//   returns: out_hb has ":method" = "GET", ":path" = "/", true
fn build_request_event_hdr_buf_slices(
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_hb:        H2EdgeHdrBuf&,
) -> bool {
    out_hb.entries.clear();
    out_hb.raw.clear();
    var committed = false;
    defer if !committed {
        out_hb.entries.clear();
        if out_hb.raw.len > 0 {
            core::secure_zeroize_slice(out_hb.raw[..]);
        }
        out_hb.raw.clear();
    };
    if pseudo.has_method {
        guard append_edge_hdr_buf_entry(out_hb, ":method", pseudo.method[..]) else { return false; }
    }
    if pseudo.has_protocol {
        guard append_edge_hdr_buf_entry(out_hb, ":protocol", pseudo.protocol[..]) else { return false; }
    }
    if pseudo.has_scheme {
        guard append_edge_hdr_buf_entry(out_hb, ":scheme", pseudo.scheme[..]) else { return false; }
    }
    if pseudo.has_authority {
        guard append_edge_hdr_buf_entry(out_hb, ":authority", pseudo.authority[..]) else { return false; }
    }
    if pseudo.has_path {
        guard append_edge_hdr_buf_entry(out_hb, ":path", pseudo.path[..]) else { return false; }
    }
    guard copy_decoded_headers_to_hdr_buf_slices(decoded, spill_entries, spill_raw, out_hb) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn normalize_edge_host_slice(raw: const u8[:]) -> const u8[:] {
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

// RFC 9113 Section 8.5: Standard HTTP/2 CONNECT tunnels carry target host:port in :authority,
// not the proxy TLS SNI hostname, so skip the RFC 9110 §15.5.20 SNI mismatch check on CONNECT.
inline fn edge_request_conflicts_sni_slices(
    tls_sni:       const u8[:],
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    if pseudo.has_method && pseudo.method[..] == "CONNECT" && !pseudo.has_protocol {
        return false;
    }
    let sni_host = normalize_edge_host_slice(tls_sni);
    guard sni_host.len > 0 else { return false; }
    var raw_auth: const u8[:] = pseudo.authority[..];
    if raw_auth.len == 0 {
        raw_auth = http::find_header(decoded, "host");
    }
    if raw_auth.len == 0 {
        for &e in spill_entries {
            let n = http::resolve_entry_name_buf(decoded.raw_buf[..], spill_raw, e);
            if n == "host" {
                raw_auth = http::resolve_entry_value_buf(decoded.raw_buf[..], spill_raw, e);
                break;
            }
        }
    }
    let auth_host = normalize_edge_host_slice(raw_auth);
    guard auth_host.len > 0 else { return true; }
    return !auth_host.eq_ascii_fold(sni_host);
}

// Distinguishes initial response headers from trailing headers when encoding an outbound
// HTTP/2 header block in `encode_and_emit_edge_headers_snap`.
enum H2EdgeBlockKind {
    // Initial or informational response `HEADERS` block (emits `:status` pseudo-header).
    Headers,
    // Trailing `HEADERS` block after response body (omits `:status`; enforces trailer rules).
    Trailer,
}

fn encode_and_emit_edge_headers_snap(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
    block_kind:    H2EdgeBlockKind,
) -> bool {
    let is_trailer = block_kind == H2EdgeBlockKind.Trailer;
    let saved_enc = slot.hpack_enc;
    let saved_pend = slot.hpack_enc_pending_size_update;
    let saved_min = slot.hpack_enc_pending_min_size;
    var committed = false;
    defer if !committed {
        slot.hpack_enc = saved_enc;
        slot.hpack_enc_pending_size_update = saved_pend;
        slot.hpack_enc_pending_min_size = saved_min;
    };

    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    guard encode_edge_response_hpack_slices(
        slot.hpack_enc,
        slot.hpack_enc_pending_size_update,
        slot.hpack_enc_pending_min_size,
        status_code,
        headers,
        spill_entries,
        spill_raw,
        g_h2_edge_hpack_scratch,
        is_trailer,
    ) else {
        return false;
    }
    guard emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], end_stream) else {
        return false;
    }
    if !is_trailer && status_code >= 200 {
        let st_idx, st_found = find_stream_idx(slot.conn, stream_id);
        if st_found && st_idx >= 0 && st_idx < slot.conn.streams.len {
            slot.conn.streams[st_idx].response_headers_sent = true;
        }
    }
    if end_stream {
        close_local_stream(slot.conn, stream_id);
    }
    committed = true;
    return true;
}

fn encode_and_emit_edge_headers(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
) -> bool {
    if slot.hpack_enc_pending_size_update {
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
            H2EdgeBlockKind.Headers,
        );
    }
    var undo = hpack_undo_begin(slot.hpack_enc);
    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    let fast_ok, enc_ok = encode_edge_response_hpack_logged(
        slot.hpack_enc, undo, status_code, headers, spill_entries, spill_raw,
        g_h2_edge_hpack_scratch, false,
    );
    if !fast_ok {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
            H2EdgeBlockKind.Headers,
        );
    }
    if !enc_ok || !emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], end_stream) {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return false;
    }
    if status_code >= 200 {
        let st_idx, st_found = find_stream_idx(slot.conn, stream_id);
        if st_found && st_idx >= 0 && st_idx < slot.conn.streams.len {
            slot.conn.streams[st_idx].response_headers_sent = true;
        }
    }
    if end_stream {
        close_local_stream(slot.conn, stream_id);
    }
    return true;
}

fn encode_and_emit_edge_trailers(
    slot:          H2EdgeSlot&,
    stream_id:     u32,
    trailers:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    if slot.hpack_enc_pending_size_update {
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, 0, trailers, spill_entries, spill_raw, true, H2EdgeBlockKind.Trailer,
        );
    }
    var undo = hpack_undo_begin(slot.hpack_enc);
    g_h2_edge_hpack_scratch.clear();
    defer {
        if g_h2_edge_hpack_scratch.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_hpack_scratch[..]);
        }
        g_h2_edge_hpack_scratch.clear();
    };
    let fast_ok, enc_ok = encode_edge_response_hpack_logged(
        slot.hpack_enc, undo, 0, trailers, spill_entries, spill_raw,
        g_h2_edge_hpack_scratch, true,
    );
    if !fast_ok {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return encode_and_emit_edge_headers_snap(
            slot, stream_id, 0, trailers, spill_entries, spill_raw, true, H2EdgeBlockKind.Trailer,
        );
    }
    if !enc_ok || !emit_edge_header_fragments(slot, stream_id, g_h2_edge_hpack_scratch[..], true) {
        hpack_undo_rollback(slot.hpack_enc, undo);
        return false;
    }
    close_local_stream(slot.conn, stream_id);
    return true;
}

fn emit_edge_misdirected_response(slot: H2EdgeSlot&, stream_id: u32) -> bool {
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    if found && s_idx >= 0 && s_idx < 128 &&
       (slot.stream_tx_fifo[s_idx].head >= 0 || slot.stream_tx_end[s_idx]) {
        return false;
    }
    let empty_hdrs = http::HeaderMap { .. };
    return encode_and_emit_edge_headers(
        slot, stream_id, rfc::STATUS_MISDIRECTED_REQUEST, empty_hdrs, empty_hdrs.entries[..0], "", true,
    );
}

fn queue_edge_hdr_event_slices(
    slot:          H2EdgeSlot&,
    sid:           u32,
    kind:          H2EdgeEventKind,
    end_stream:    bool,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    pseudo:        const PseudoHeaders&,
) -> bool {
    let h_slot = alloc_edge_hdr_buf();
    let h_idx = h_slot.slot_idx;
    guard h_slot.generation != 0 && h_idx >= 0 && h_idx < g_h2_edge_hdr_bufs.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    let ok_hdrs = if kind == H2EdgeEventKind.RequestEnd {
        copy_decoded_headers_to_hdr_buf_slices(
            decoded, spill_entries, spill_raw, g_h2_edge_hdr_bufs[h_idx].value,
        )
    } else {
        build_request_event_hdr_buf_slices(
            pseudo, decoded, spill_entries, spill_raw, g_h2_edge_hdr_bufs[h_idx].value,
        )
    };
    guard ok_hdrs else {
        free_edge_hdr_buf(h_slot);
        return reject_edge_stream(slot, sid, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    guard enqueue_edge_event(slot, kind, sid, h_slot, "", end_stream, 0) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

fn commit_decoded_edge_headers(
    slot:          H2EdgeSlot&,
    sid:           u32,
    block_kind:    H2EdgeBlockKind,
    end_stream:    bool,
    rej_err:       u32,
    dec_err:       u32,
    pseudo:        const PseudoHeaders&,
    decoded:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    let is_trailer = block_kind == H2EdgeBlockKind.Trailer;
    if dec_err == rfc::H2_ERR_COMPRESSION_ERROR || dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
        return fail_edge_connection(slot, dec_err);
    }
    let hdr_err = if dec_err != rfc::H2_ERR_NO_ERROR { dec_err } else { rej_err };
    if hdr_err != rfc::H2_ERR_NO_ERROR {
        return reject_edge_stream(slot, sid, hdr_err);
    }
    if is_trailer {
        return queue_edge_hdr_event_slices(
            slot, sid, H2EdgeEventKind.RequestEnd, true, decoded, spill_entries, spill_raw, pseudo,
        );
    }
    // RFC 9113 Section 8.3.1: Request Pseudo-Header Fields - Requests must omit :status and carry :method.
    if pseudo.has_status || !pseudo.has_method {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    // RFC 8441 Section 4: Using Extended CONNECT - Reject :protocol unless SETTINGS_ENABLE_CONNECT_PROTOCOL is enabled.
    if pseudo.has_protocol && slot.conn.enable_connect_protocol == 0 {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    // RFC 9113 Section 8.1.1: Malformed Messages - Non-zero Content-Length on an END_STREAM HEADERS frame is malformed.
    if end_stream && pseudo.has_content_length && pseudo.content_length_val != 0 {
        return reject_edge_stream(slot, sid, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let s_idx, found = find_stream_idx(slot.conn, sid);
    if found && pseudo.has_content_length && s_idx >= 0 && s_idx < slot.conn.streams.len {
        slot.conn.streams[s_idx].declared_content_length = pseudo.content_length_val;
    }
    if edge_request_conflicts_sni_slices(slot.tls_sni[..], pseudo, decoded, spill_entries, spill_raw) {
        return emit_edge_misdirected_response(slot, sid);
    }
    return queue_edge_hdr_event_slices(
        slot, sid, H2EdgeEventKind.RequestHead, end_stream, decoded, spill_entries, spill_raw, pseudo,
    );
}

fn finalize_edge_header_block_spill(
    slot:       H2EdgeSlot&,
    sid:        u32,
    block_kind: H2EdgeBlockKind,
    end_stream: bool,
    rej_err:    u32,
    src_bytes:  const u8[:],
) -> bool {
    var pseudo = PseudoHeaders { is_trailer: block_kind == H2EdgeBlockKind.Trailer, .. };
    var decoded = http::HeaderMap { .. };
    var decoded_arena = http::OverflowArena { .. };
    defer {
        http::reset_overflow_arena(decoded_arena);
        core::secure_zeroize_slice(decoded.raw_buf[..]);
    };
    let dec_err = decode_hpack_to_map_spill(
        slot.conn.hpack_dec,
        src_bytes,
        pseudo,
        decoded,
        decoded_arena,
        slot.conn.max_header_list_size,
        true,
    );
    return commit_decoded_edge_headers(
        slot, sid, block_kind, end_stream, rej_err, dec_err,
        pseudo, decoded, decoded_arena.spill_entries[..], decoded_arena.spill_raw[..],
    );
}

fn finalize_edge_header_block_slice(slot: H2EdgeSlot&, src_bytes: const u8[:]) -> bool {
    let sid = slot.hdr_stream_id;
    let is_trailer = slot.hdr_is_trailer;
    let block_kind = if is_trailer { H2EdgeBlockKind.Trailer } else { H2EdgeBlockKind.Headers };
    let end_stream = slot.hdr_end_stream;
    let rej_err = slot.hdr_reject_err;
    slot.hdr_stream_id = 0;
    slot.hdr_reject_err = rfc::H2_ERR_NO_ERROR;

    if src_bytes.len > 4096 {
        return finalize_edge_header_block_spill(slot, sid, block_kind, end_stream, rej_err, src_bytes);
    }
    clear_pseudo_headers(g_h2_edge_dec_pseudo, false);
    g_h2_edge_dec_pseudo.is_trailer = is_trailer;
    g_h2_edge_dec_map.clear();
    g_h2_edge_dec_name.clear();
    g_h2_edge_dec_val.clear();
    defer {
        if g_h2_edge_dec_map.raw_buf.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_dec_map.raw_buf[..]);
        }
        g_h2_edge_dec_map.clear();
        if g_h2_edge_dec_val.len > 0 {
            core::secure_zeroize_slice(g_h2_edge_dec_val[..]);
        }
        g_h2_edge_dec_val.clear();
        g_h2_edge_dec_name.clear();
        clear_pseudo_headers(g_h2_edge_dec_pseudo, false);
    };
    // RFC 9113 Section 4.3: Field Section Compression and Decompression - Keep HPACK table state synchronized.
    let dec_err = decode_hpack_to_map_with_scratch(
        slot.conn.hpack_dec,
        src_bytes,
        g_h2_edge_dec_pseudo,
        g_h2_edge_dec_map,
        g_h2_edge_dec_name,
        g_h2_edge_dec_val,
        slot.conn.max_header_list_size,
        true,
    );
    if (dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM || dec_err == rfc::H2_ERR_COMPRESSION_ERROR) &&
       slot.conn.max_header_list_size > 8192 {
        return finalize_edge_header_block_spill(slot, sid, block_kind, end_stream, rej_err, src_bytes);
    }
    return commit_decoded_edge_headers(
        slot, sid, block_kind, end_stream, rej_err, dec_err,
        g_h2_edge_dec_pseudo, g_h2_edge_dec_map, g_h2_edge_dec_map.entries[..0], "",
    );
}

fn finalize_edge_header_block(slot: H2EdgeSlot&) -> bool {
    let acc_idx = core::nest_lookup(g_h2_edge_hdr_accums[..], slot.header_accum_h);
    var src_bytes: const u8[:] = "";
    if acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len {
        let acc .= g_h2_edge_hdr_accums[acc_idx].value;
        let alen = acc.buf.len;
        if alen >= 0 && alen <= acc.buf.cap {
            src_bytes = acc.buf[..alen];
        }
    }
    let ok = finalize_edge_header_block_slice(slot, src_bytes);
    release_edge_hdr_accum(slot);
    return ok;
}

// RFC 7540 Section 5.3.1: Stream Dependencies - Returns PROTOCOL_ERROR if HEADERS+PRIORITY depends on itself.
inline fn headers_priority_self_dep_error(
    hdr:                   const FrameHeader&,
    payload:               const u8[:],
    no_rfc7540_priorities: bool,
) -> u32 {
    guard !no_rfc7540_priorities && (hdr.flags & rfc::H2_FLAG_PRIORITY) != 0 else {
        return rfc::H2_ERR_NO_ERROR;
    }
    let prio_off: i64 = if (hdr.flags & rfc::H2_FLAG_PADDED) != 0 { 1 } else { 0 };
    let dep_raw = goose_core::read_be_u32(payload, prio_off) & 0x7FFFFFFF;
    return if dep_raw == hdr.stream_id { rfc::H2_ERR_PROTOCOL_ERROR } else { rfc::H2_ERR_NO_ERROR };
}

fn ingest_edge_headers_or_continuation(
    slot:       H2EdgeSlot&,
    hdr:        const FrameHeader&,
    payload:    const u8[:],
    is_trailer: bool,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        let hpack_frag, ext_err = extract_headers_frame_payload(hdr, payload, true);
        if ext_err != rfc::H2_ERR_NO_ERROR {
            return fail_edge_connection(slot, ext_err);
        }
        slot.hdr_stream_id = hdr.stream_id;
        slot.hdr_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        slot.hdr_is_trailer = is_trailer;
        slot.hdr_reject_err = headers_priority_self_dep_error(
            hdr, payload, slot.conn.no_rfc7540_priorities,
        );
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
            return finalize_edge_header_block_slice(slot, hpack_frag);
        }
        let acc_idx = ensure_edge_hdr_accum(slot);
        guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
        let acc .= g_h2_edge_hdr_accums[acc_idx].value.buf;
        acc.clear();
        guard acc.try_append(hpack_frag) else {
            return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
        return true;
    }
    guard hdr.stream_id == slot.hdr_stream_id else {
        return fail_edge_connection(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let acc_idx = ensure_edge_hdr_accum(slot);
    guard acc_idx >= 0 && acc_idx < g_h2_edge_hdr_accums.len else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    guard g_h2_edge_hdr_accums[acc_idx].value.buf.try_append(payload) else {
        return fail_edge_connection(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 {
        return finalize_edge_header_block(slot);
    }
    return true;
}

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

// ---- Outbound HPACK Response & Header Fragmentation Helpers --------------

checkfree inline fn has_ascii_upper_h2(s: const u8[:]) -> bool {
    for c in s {
        if c >= 'A' && c <= 'Z' { return true; }
    }
    return false;
}

fn encode_h2_resp_name_val_logged(
    dt:         DynamicTable&,
    undo:       HpackUndoLog&,
    eff_name:   const u8[:],
    val:        const u8[:],
    is_sens:    bool,
    out:        u8[>..]&,
    is_trailer: bool,
) -> bool, bool {
    guard validate_field_syntax(eff_name, val) else { return true, false; }
    if is_trailer && h2_internal::is_forbidden_h2_trailer(eff_name) {
        return true, false;
    }
    let idx_mode = if is_sens {
        HpackIndexing.NeverIndexed
    } else {
        select_hpack_indexing(eff_name, val, dt.current_max_size as i64)
    };
    return encode_hpack_field_logged(dt, undo, out, eff_name, val, idx_mode, true);
}

fn encode_single_edge_resp_header_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    e:             const http::HeaderEntry&,
    lower_name:    u8[..256]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    let raw_name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
    let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
    let in_conn = http::entries_have_connection_token(headers.entries[..], headers.raw_buf[..], spill_raw, raw_name) ||
        http::entries_have_connection_token(spill_entries, headers.raw_buf[..], spill_raw, raw_name);
    if (raw_name.len > 0 && raw_name[0] == ':') || is_forbidden_h2_field(raw_name) || in_conn {
        return true, !is_trailer;
    }
    guard raw_name.len > 0 && raw_name.len <= 65535 else { return true, false; }
    let is_sens = http::is_sensitive(e);
    if has_ascii_upper_h2(raw_name) {
        if raw_name.len > 256 {
            return false, false;
        }
        lower_name.clear();
        raw_name.to_lower_ascii(lower_name);
        return encode_h2_resp_name_val_logged(
            dt, undo, lower_name[..], val, is_sens, out, is_trailer,
        );
    }
    return encode_h2_resp_name_val_logged(dt, undo, raw_name, val, is_sens, out, is_trailer);
}

fn encode_edge_resp_entries_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    lower_name:    u8[..256]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    for &e in entries {
        let fast_ok, ok = encode_single_edge_resp_header_logged(
            dt, undo, headers, spill_entries, spill_raw, e, lower_name, out, is_trailer,
        );
        if !fast_ok || !ok {
            return fast_ok, ok;
        }
    }
    return true, true;
}

// Fast-path response HPACK encoder using 352 B `HpackUndoLog` instead of 230 KiB `DynamicTable` copies.
fn encode_edge_response_hpack_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    let mark = out.len;
    if !is_trailer {
        var st_buf: u8[..8] = [];
        let st_val: i64 = status_code;
        st_val.format_i64_dec(st_buf);
        let fast_st, ok_st = encode_hpack_field_logged(
            dt, undo, out, ":status", st_buf[..], HpackIndexing.Incremental, true,
        );
        if !fast_st || !ok_st {
            out.resize(mark);
            return fast_st, ok_st;
        }
    }
    var lower_name: u8[..256] = [];
    let fast1, ok1 = encode_edge_resp_entries_logged(
        dt, undo, headers.entries[..], headers, spill_entries, spill_raw, lower_name, out, is_trailer,
    );
    if !fast1 || !ok1 {
        out.resize(mark);
        return fast1, ok1;
    }
    if spill_entries.len > 0 {
        let fast2, ok2 = encode_edge_resp_entries_logged(
            dt, undo, spill_entries, headers, spill_entries, spill_raw, lower_name, out, is_trailer,
        );
        if !fast2 || !ok2 {
            out.resize(mark);
            return fast2, ok2;
        }
    }
    return true, true;
}

fn encode_single_edge_resp_header_slices(
    dt:            DynamicTable&,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    e:             const http::HeaderEntry&,
    lower_name:    u8[>..]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool {
    let raw_name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
    let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
    let in_conn = http::entries_have_connection_token(headers.entries[..], headers.raw_buf[..], spill_raw, raw_name) ||
        http::entries_have_connection_token(spill_entries, headers.raw_buf[..], spill_raw, raw_name);
    if (raw_name.len > 0 && raw_name[0] == ':') || is_forbidden_h2_field(raw_name) || in_conn {
        return !is_trailer;
    }
    guard raw_name.len > 0 && raw_name.len <= 65535 else { return false; }
    lower_name.clear();
    raw_name.to_lower_ascii(lower_name);
    guard validate_field_syntax(lower_name[..], val) else { return false; }
    if is_trailer && h2_internal::is_forbidden_h2_trailer(lower_name[..]) {
        return false;
    }
    let idx_mode = if http::is_sensitive(e) {
        HpackIndexing.NeverIndexed
    } else {
        select_hpack_indexing(lower_name[..], val, dt.current_max_size as i64)
    };
    return encode_hpack_field(dt, out, lower_name[..], val, idx_mode, true);
}

fn encode_edge_resp_entries_slices(
    dt:            DynamicTable&,
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    lower_name:    u8[>..]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool {
    for &e in entries {
        guard encode_single_edge_resp_header_slices(
            dt, headers, spill_entries, spill_raw, e, lower_name, out, is_trailer,
        ) else {
            return false;
        }
    }
    return true;
}

// Encodes HTTP/2 response `:status` (or trailers when `is_trailer`) and headers into `out`.
//
// Example:
//   status_code = 200, headers = {"content-type": "text/plain"}
//   returns: out holds HPACK bytes with ":status: 200", ok = true
fn encode_edge_response_hpack_slices(
    dt:                DynamicTable&,
    pending_sz_update: bool&,
    pending_min_sz:    u64&,
    status_code:       i32,
    headers:           const http::HeaderMap&,
    spill_entries:     const http::HeaderEntry[:],
    spill_raw:         const u8[:],
    out:               u8[>..]&,
    is_trailer:        bool = false,
) -> bool {
    let saved_dt = dt;
    let saved_pending = pending_sz_update;
    let saved_min = pending_min_sz;
    let mark = out.len;
    var committed = false;
    defer if !committed {
        dt = saved_dt;
        pending_sz_update = saved_pending;
        pending_min_sz = saved_min;
        out.resize(mark);
    };

    if pending_sz_update {
        if pending_min_sz < dt.current_max_size {
            guard rfc::hpack_encode_int(out, pending_min_sz, 5, 0x20) else { return false; }
        }
        guard rfc::hpack_encode_int(out, dt.current_max_size, 5, 0x20) else { return false; }
        pending_sz_update = false;
        pending_min_sz = dt.current_max_size;
    }

    if !is_trailer {
        var st_buf: u8[..8] = [];
        let st_val: i64 = status_code;
        st_val.format_i64_dec(st_buf);
        guard encode_hpack_field(dt, out, ":status", st_buf[..], HpackIndexing.Incremental, true) else {
            return false;
        }
    }

    var lower_name: u8[>..] = [];
    guard encode_edge_resp_entries_slices(
        dt, headers.entries[..], headers, spill_entries, spill_raw, lower_name, out, is_trailer,
    ) else {
        return false;
    }
    if spill_entries.len > 0 {
        guard encode_edge_resp_entries_slices(
            dt, spill_entries, headers, spill_entries, spill_raw, lower_name, out, is_trailer,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}

inline fn calc_edge_hdr_flags(off: i64, next_off: i64, total_len: i64, end_stream: bool) -> u8 {
    var flags: u8 = 0;
    if off == 0 && end_stream {
        flags |= rfc::H2_FLAG_END_STREAM;
    }
    if next_off == total_len {
        flags |= rfc::H2_FLAG_END_HEADERS;
    }
    return flags;
}

fn emit_edge_header_fragments(
    slot:        H2EdgeSlot&,
    stream_id:   u32,
    hpack_bytes: const u8[:],
    end_stream:  bool,
) -> bool {
    let mark = edge_wire_out_len(slot);
    var committed = false;
    defer if !committed {
        let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
        if wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len {
            g_h2_edge_wire_outs[wo_idx].value.buf.resize(mark);
        }
        if mark == 0 {
            release_edge_wire_out(slot);
        }
    };
    let def_mf:  i64 = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    let peer_mf: i64 = slot.conn.peer_max_frame_size;
    let max_frame = max(def_mf, peer_mf);

    let total = hpack_bytes.len;
    if total == 0 {
        let flags = calc_edge_hdr_flags(0, 0, 0, end_stream);
        guard append_edge_frame(slot, rfc::H2_FRAME_HEADERS, flags, stream_id, "") else {
            return false;
        }
        committed = true;
        return true;
    }
    var off: i64 = 0;
    while off < total {
        let cur_off = off;
        guard cur_off >= 0 && cur_off < hpack_bytes.len else { return false; }
        let take = min(total - cur_off, max_frame);
        let next_off = cur_off + take;
        guard next_off >= cur_off && next_off <= hpack_bytes.len else { return false; }
        let ftype = if cur_off == 0 { rfc::H2_FRAME_HEADERS } else { rfc::H2_FRAME_CONTINUATION };
        let flags = calc_edge_hdr_flags(cur_off, next_off, total, end_stream);
        let frag = hpack_bytes[cur_off..next_off];
        guard append_edge_frame(slot, ftype, flags, stream_id, frag) else {
            return false;
        }
        off = next_off;
    }
    committed = true;
    return true;
}

// ---- Public Sans-IO Streaming Server API ---------------------------------

fn current_edge_ms() -> u64 {
    let dur = core::Duration { nanos: max(0, core::sim_now_ns()) };
    let ms = max(0, dur.as_millis());
    return ms as u64;
}

fn reset_h2_conn_streams_inplace(conn: Connection&) {
    let prev_streams = conn.streams.len;
    guard prev_streams > 0 else { return; }
    conn.stream_ctrl = [core::SWAR_CTRL_EMPTY; 256];
    conn.active_stream_bitmap[0] = 0;
    conn.active_stream_bitmap[1] = 0;
    for i in prev_streams {
        guard i >= 0 && i < 128 else { break; }
        conn.stream_nodes[i] = StreamNode { .. };
    }
    conn.streams.clear();
}

// Resets an `http2::Connection` in place without zero-copying its 115 KiB `hpack_dec` backing.
fn reset_h2_connection_inplace(
    conn:            Connection&,
    now_ms:          u64,
    max_header_list: u32,
    max_concurrent:  u32,
    init_win:        u32,
    enable_connect:  bool,
) {
    reset_dynamic_table_inplace(conn.hpack_dec, rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
    conn.conn_send_window = 65535;
    conn.conn_recv_window = 65535;
    conn.peer_initial_window_size = 65535;
    conn.local_initial_window_size = init_win;
    conn.local_max_frame_size = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    conn.peer_max_frame_size = 16384;
    conn.max_header_list_size = max_header_list;
    conn.max_concurrent_streams = max_concurrent;
    conn.active_stream_count = 0;
    conn.last_peer_stream_id = 0;
    conn.last_local_stream_id = 0;
    conn.is_server = true;
    conn.enable_push = false;
    conn.enable_connect_protocol = if enable_connect { 1 } else { 0 };
    conn.unclaimed_recv_window = 0;
    conn.coalesce_window_updates = false;
    reset_h2_conn_streams_inplace(conn);
    conn.idle_priorities.clear();
    conn.continuation_stream_id = 0;
    conn.continuation_frames_cnt = 0;
    conn.accumulated_header_size = 0;
    conn.continuation_start_ms = 0;
    conn.max_header_block_duration_ms = 10000;
    conn.reset_limiter = core::TokenBucket {
        tokens:         h2_internal::DEFAULT_RESET_BURST,
        burst:          h2_internal::DEFAULT_RESET_BURST,
        rate_per_sec:   h2_internal::DEFAULT_RESET_RATE,
        last_refill_ms: now_ms,
    };
    conn.tiny_data_limiter = core::TokenBucket {
        tokens:         h2_internal::DEFAULT_TINY_DATA_BURST,
        burst:          h2_internal::DEFAULT_TINY_DATA_BURST,
        rate_per_sec:   h2_internal::DEFAULT_TINY_DATA_RATE,
        last_refill_ms: now_ms,
    };
    conn.priority_update_limiter = core::TokenBucket {
        tokens:         h2_internal::DEFAULT_PRIORITY_UPDATE_BURST,
        burst:          h2_internal::DEFAULT_PRIORITY_UPDATE_BURST,
        rate_per_sec:   h2_internal::DEFAULT_PRIORITY_UPDATE_RATE,
        last_refill_ms: now_ms,
    };
    conn.control_frame_limiter = core::TokenBucket {
        tokens:         h2_internal::DEFAULT_CTRL_FRAME_BURST,
        burst:          h2_internal::DEFAULT_CTRL_FRAME_BURST,
        rate_per_sec:   h2_internal::DEFAULT_CTRL_FRAME_RATE,
        last_refill_ms: now_ms,
    };
    conn.empty_frame_streak = 0;
    conn.pending_control_frames = 0;
    conn.concurrency_violations = 0;
    conn.initial_window_update_count = 0;
    conn.client_sent_priority = false;
    conn.no_rfc7540_priorities = false;
    conn.peer_no_rfc7540_set = false;
    conn.is_behind_proxy = false;
    conn.bucket_prefer_incremental = [false; 8];
    conn.bucket_last_inc_idx = [-1; 8];
    conn.urgency_streak_count = 0;
    conn.active_urgency_mask = 0;
    conn.urgency_heads = [-1; 8];
    conn.urgency_tails = [-1; 8];
    conn.shutdown_notice_sent = false;
    conn.shutdown_ping_opaque = 0x57494E47474F4157;
    conn.goaway_sent = false;
    conn.goaway_received = false;
    conn.goaway_last_stream_id = 0;
    conn.goaway_error_code = 0;
}

fn reset_h2_edge_slot_inplace(
    slot:           H2EdgeSlot&,
    now_ms:         u64,
    max_concurrent: u32,
    init_win:       u32,
    enable_connect: bool,
) {
    let prev_streams = min(slot.conn.streams.len, 128);
    for i in prev_streams {
        guard i >= 0 && i < 128 else { break; }
        slot.stream_unclaimed_id[i] = 0;
        slot.stream_unclaimed_rx[i] = 0;
        slot.stream_tx_fifo[i] = core::NestFifo { .. };
        slot.stream_tx_off[i] = 0;
        slot.stream_tx_end[i] = false;
    }
    reset_h2_connection_inplace(
        slot.conn, now_ms, H2_EDGE_MAX_HEADER_LIST, max_concurrent, init_win, enable_connect,
    );
    reset_dynamic_table_inplace(slot.hpack_enc, rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
    slot.preface_done = false;
    slot.first_settings_received = false;
    slot.conn_failed = false;
    slot.hpack_enc_pending_size_update = false;
    slot.hpack_enc_pending_min_size = rfc::HPACK_DEFAULT_MAX_DYN_SIZE;
    slot.has_peer_max_header_list_size = false;
    slot.peer_max_concurrent_streams = 128;
    slot.peer_max_header_list_size = 0;
    slot.queued_control_acks = 0;
    slot.refused_cont_stream_id = 0;
    slot.refused_cont_frames_cnt = 0;
    slot.refused_cont_start_ms = 0;
    slot.refused_reject_code = rfc::H2_ERR_REFUSED_STREAM;
    slot.hdr_stream_id = 0;
    slot.hdr_end_stream = false;
    slot.hdr_is_trailer = false;
    slot.hdr_reject_err = 0;
    slot.ev_fifo = core::NestFifo { .. };
    slot.queued_events = 0;
    slot.queued_data_chunks = 0;
    slot.pending_data_bytes = 0;
    slot.wire_in_h = core::NestHandle { .. };
    slot.wire_out_h = core::NestHandle { .. };
    slot.header_accum_h = core::NestHandle { .. };
    slot.ev_hdr_h = core::NestHandle { .. };
    slot.ev_data_h = core::NestHandle { .. };
    slot.tls_sni.clear();
    slot.shutdown_error_code = 0;
    slot.queued_tx_bytes = 0;
    slot.pending_settings.clear();
}

// Opens a thread-local HTTP/2 server session initialized with server settings preface.
fn h2_edge_open(
    max_concurrent_streams:  u32  = 128,
    initial_window_size:     u32  = 65535,
    enable_connect_protocol: bool = false,
) -> H2EdgeSession {
    let now_ms = current_edge_ms();
    let eff_mcs = min(max_concurrent_streams, H2_EDGE_MAX_STREAMS);
    let eff_win = min(initial_window_size, rfc::H2_MAX_WINDOW_SIZE);
    let h, ok = core::nest_arena_acquire_with(
        g_h2_edge_slots, g_h2_edge_slots_fs, MAX_H2_EDGE_SLOTS as i32,
    ) { s =>
        reset_h2_edge_slot_inplace(s, now_ms, eff_mcs, eff_win, enable_connect_protocol);
    };
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_edge_slots.len else {
        return H2EdgeSession { .. };
    }

    let slot .= g_h2_edge_slots[idx].value;
    let _ = emit_server_initial_settings(slot);
    return H2EdgeSession { slot_idx: h.slot_idx, generation: h.generation };
}

// Records the negotiated TLS SNI hostname on `sess` for RFC 9110 §15.5.20 authority checks.
fn h2_edge_set_tls_sni(sess: H2EdgeSession&, tls_sni: const u8[:]) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    let norm = normalize_edge_host_slice(tls_sni);
    slot.tls_sni.clear();
    guard norm.len == 0 || slot.tls_sni.try_set(norm) else { return false; }
    return true;
}

// Closes an `H2EdgeSession`, releasing all pooled events, header maps, and slot buffers idempotently.
fn h2_edge_close(sess: H2EdgeSession&) {
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    let idx = lookup_live_edge_slot_idx(sess);
    sess = H2EdgeSession { .. };
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return; }
    let slot .= g_h2_edge_slots[idx].value;
    clear_all_tx_queues(slot);
    release_staged_edge_data_chunk(slot, true);
    clear_slot_event_queue(slot);
    clear_slot_ev_hdr(slot);
    release_edge_hdr_accum(slot);
    release_edge_wire_in(slot);
    release_edge_wire_out(slot);
    let ok_rel = core::nest_release_with(g_h2_edge_slots[..], g_h2_edge_slots_fs, h) { s =>
        let dec_n = min(s.conn.hpack_dec.arena_write_pos as i64, s.conn.hpack_dec.arena.len);
        if dec_n > 0 && dec_n <= s.conn.hpack_dec.arena.len {
            core::secure_zeroize_slice(s.conn.hpack_dec.arena[..dec_n]);
        }
        let enc_n = min(s.hpack_enc.arena_write_pos as i64, s.hpack_enc.arena.len);
        if enc_n > 0 && enc_n <= s.hpack_enc.arena.len {
            core::secure_zeroize_slice(s.hpack_enc.arena[..enc_n]);
        }
        reset_dynamic_table_inplace(s.conn.hpack_dec, rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
        reset_dynamic_table_inplace(s.hpack_enc, rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
        s.tls_sni.clear();
    };
    guard ok_rel else { return; }
    if g_h2_edge_slots_fs.live_count == 0 {
        let _ = h2_edge_trim_pools_keep(1);
    }
}

fn step_edge_feed_loop(slot: H2EdgeSlot&, wire_chunk: const u8[:], now_ms: u64) -> i64, bool {
    let chunk_len = wire_chunk.len;
    var pos: i64 = 0;
    while pos < chunk_len {
        if !slot.preface_done {
            guard consume_edge_preface(slot, wire_chunk, pos) else {
                return pos, false;
            }
            continue;
        }
        var more = false;
        var ok = false;
        if edge_wire_in_len(slot) > 0 {
            more, ok = process_buffered_wire_in_frame(slot, wire_chunk, pos, now_ms);
        } else {
            more, ok = process_direct_chunk_frame(slot, wire_chunk, pos, now_ms);
        }
        if !ok || !more { return pos, ok; }
    }
    return pos, true;
}

// Feeds incoming TLS application bytes into `sess`, emitting parsed wire replies and queueing events.
//
// Example:
//   wire_chunk = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + <SETTINGS>
//   returns: consumed = wire_chunk.len, ok = true
fn h2_edge_feed(sess: H2EdgeSession&, wire_chunk: const u8[:]) -> i64, bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0, false; }
    let slot .= g_h2_edge_slots[idx].value;
    release_staged_edge_data_chunk(slot, false);
    guard !slot.conn_failed else { return 0, false; }
    guard wire_chunk.len > 0 else { return 0, true; }
    return step_edge_feed_loop(slot, wire_chunk, current_edge_ms());
}

fn pop_edge_event_head(
    sess:         const H2EdgeSession&,
    out_slot_idx: i64&,
    out_ev_h:     core::NestHandle&,
    out_node:     H2EdgeEventNode&,
) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    release_staged_edge_data_chunk(slot, false);
    let ev_h, has_ev = core::nest_fifo_pop(g_h2_edge_events[..], slot.ev_fifo);
    let ev_idx = ev_h.slot_idx;
    guard has_ev && ev_idx >= 0 && ev_idx < g_h2_edge_events.len else { return false; }

    let node = g_h2_edge_events[ev_idx].value;
    slot.queued_events = goose_core::sub_sat_i64(slot.queued_events, 1);
    let c_idx = core::nest_lookup(g_h2_edge_data_chunks[..], node.chunk_h);
    if c_idx >= 0 && c_idx < g_h2_edge_data_chunks.len {
        let chunk_len = g_h2_edge_data_chunks[c_idx].value.buf.len;
        slot.ev_data_h = node.chunk_h;
        g_h2_edge_events[ev_idx].value.chunk_h = core::NestHandle { .. };
        slot.queued_data_chunks = goose_core::sub_sat_i64(slot.queued_data_chunks, 1);
        slot.pending_data_bytes = goose_core::sub_sat_i64(slot.pending_data_bytes, chunk_len);
        if !slot.conn_failed && slot.pending_data_bytes <= H2_EDGE_MAX_UNPOLLED_REPLENISH_BYTES {
            flush_deferred_edge_recv_windows(slot);
        }
    }
    clear_slot_ev_hdr(slot);
    out_slot_idx = idx;
    out_ev_h = ev_h;
    out_node = node;
    return true;
}

inline fn stage_edge_event_data(
    slot:     const H2EdgeSlot&,
    out_data: const u8[:]&,
) -> bool {
    if slot.ev_data_h.generation == 0 {
        out_data = "";
        return true;
    }
    let ci = core::nest_lookup(g_h2_edge_data_chunks[..], slot.ev_data_h);
    guard ci >= 0 && ci < g_h2_edge_data_chunks.len else { return false; }
    let ch_buf .= g_h2_edge_data_chunks[ci].value.buf;
    let blen = ch_buf.len;
    guard blen >= 0 && blen <= ch_buf.cap else { return false; }
    out_data = ch_buf[..blen];
    return true;
}

fn copy_hdr_buf_to_legacy_map(hb: const H2EdgeHdrBuf&, out_headers: http::HeaderMap&) -> bool {
    guard hb.raw.len <= 8192 && hb.entries.len <= 128 else { return false; }
    for &e in hb.entries {
        let nb: i64 = e.name_begin;
        let ne: i64 = e.name_end;
        let vb: i64 = e.values_begin;
        let ve: i64 = e.values_end;
        guard nb >= 0 && nb <= ne && ne <= hb.raw.len else { return false; }
        guard vb >= 0 && vb <= ve && ve <= hb.raw.len else { return false; }
        let name_slice = hb.raw[nb..ne];
        let val_slice = hb.raw[vb..ve];
        guard out_headers.append_header(name_slice, val_slice) else { return false; }
        if http::is_sensitive(e) && out_headers.entries.len > 0 {
            out_headers.entries[out_headers.entries.len - 1].flags |= http::HEADER_FLAG_SENSITIVE;
        }
    }
    return true;
}

fn can_legacy_poll_head(sess: const H2EdgeSession&) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return true; }
    let slot .= g_h2_edge_slots[idx].value;
    let head_idx = slot.ev_fifo.head as i64;
    guard head_idx >= 0 && head_idx < g_h2_edge_events.len else { return true; }
    let hi = core::nest_lookup(g_h2_edge_hdr_bufs[..], g_h2_edge_events[head_idx].value.header_h);
    guard hi >= 0 && hi < g_h2_edge_hdr_bufs.len else { return true; }
    let hb .= g_h2_edge_hdr_bufs[hi].value;
    return hb.raw.len <= 8192 && hb.entries.len <= 128;
}

inline fn clear_h2_edge_event_inplace(out_ev: H2EdgeEvent&) {
    out_ev.kind = H2EdgeEventKind.None;
    out_ev.stream_id = 0;
    out_ev.headers.clear();
    out_ev.data = "";
    out_ev.end_stream = false;
    out_ev.error_code = 0;
}

// Pops the next event into `out_ev` when headers fit `HeaderMap` (<= 8192 B / 128 entries).
// Leaves oversized events queued and returns `false` (use `_spill` or `_view`).
// Any `out_ev.data` slice remains valid until the next poll, feed, or close on `sess`.
// Polling `RequestData` may queue deferred `WINDOW_UPDATE` frames; drain with `h2_edge_drain_wire`.
fn h2_edge_poll_event(sess: H2EdgeSession&, out_ev: H2EdgeEvent&) -> bool {
    clear_h2_edge_event_inplace(out_ev);
    guard can_legacy_poll_head(sess) else { return false; }
    var slot_idx: i64 = -1;
    var ev_h = core::NestHandle { .. };
    var node = H2EdgeEventNode { .. };
    guard pop_edge_event_head(sess, slot_idx, ev_h, node) else { return false; }
    defer free_edge_event_node(ev_h);
    let s_idx = slot_idx;
    guard s_idx >= 0 && s_idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[s_idx].value;

    var committed = false;
    defer if !committed { clear_h2_edge_event_inplace(out_ev); };

    out_ev.kind = node.kind;
    out_ev.stream_id = node.stream_id;
    out_ev.end_stream = node.end_stream;
    out_ev.error_code = node.error_code;
    let hi = core::nest_lookup(g_h2_edge_hdr_bufs[..], node.header_h);
    if hi >= 0 && hi < g_h2_edge_hdr_bufs.len {
        guard copy_hdr_buf_to_legacy_map(g_h2_edge_hdr_bufs[hi].value, out_ev.headers) else {
            return false;
        }
    }
    guard stage_edge_event_data(slot, out_ev.data) else { return false; }
    committed = true;
    return true;
}

// Pops the next event into `out_ev` + `out_arena`, spilling headers up to 64 KiB / 512 entries when needed.
// Polling `RequestData` may queue deferred `WINDOW_UPDATE` frames; drain with `h2_edge_drain_wire`.
fn h2_edge_poll_event_spill(
    sess:      H2EdgeSession&,
    out_ev:    H2EdgeEvent&,
    out_arena: http::OverflowArena&,
) -> bool {
    clear_h2_edge_event_inplace(out_ev);
    http::reset_overflow_arena(out_arena);
    var slot_idx: i64 = -1;
    var ev_h = core::NestHandle { .. };
    var node = H2EdgeEventNode { .. };
    guard pop_edge_event_head(sess, slot_idx, ev_h, node) else { return false; }
    defer free_edge_event_node(ev_h);
    let s_idx = slot_idx;
    guard s_idx >= 0 && s_idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[s_idx].value;

    var committed = false;
    defer if !committed {
        clear_h2_edge_event_inplace(out_ev);
        http::reset_overflow_arena(out_arena);
    };

    out_ev.kind = node.kind;
    out_ev.stream_id = node.stream_id;
    out_ev.end_stream = node.end_stream;
    out_ev.error_code = node.error_code;
    let hi = core::nest_lookup(g_h2_edge_hdr_bufs[..], node.header_h);
    if hi >= 0 && hi < g_h2_edge_hdr_bufs.len {
        let hb .= g_h2_edge_hdr_bufs[hi].value;
        let hv = http::HeaderView { entries: hb.entries[..], raw: hb.raw[..] };
        guard http::header_view_copy_to_spill(hv, out_ev.headers, out_arena) else { return false; }
    }
    guard stage_edge_event_data(slot, out_ev.data) else { return false; }
    committed = true;
    return true;
}

// Pops the next event into `out_ev` with a zero-copy `http::HeaderView` transferred from the event pool.
// Both `out_ev.headers` and `out_ev.data` remain valid until the next poll, feed, or close.
// Polling `RequestData` may queue deferred `WINDOW_UPDATE` frames; drain with `h2_edge_drain_wire`.
fn h2_edge_poll_event_view(sess: H2EdgeSession&, out_ev: H2EdgeEventView&) -> bool {
    out_ev = H2EdgeEventView { .. };
    var slot_idx: i64 = -1;
    var ev_h = core::NestHandle { .. };
    var node = H2EdgeEventNode { .. };
    guard pop_edge_event_head(sess, slot_idx, ev_h, node) else { return false; }
    defer free_edge_event_node(ev_h);
    let s_idx = slot_idx;
    guard s_idx >= 0 && s_idx < g_h2_edge_slots.len else { return false; }

    let slot .= g_h2_edge_slots[s_idx].value;
    var committed = false;
    defer if !committed {
        out_ev = H2EdgeEventView { .. };
        clear_slot_ev_hdr(slot);
    };

    out_ev = H2EdgeEventView {
        kind:       node.kind,
        stream_id:  node.stream_id,
        end_stream: node.end_stream,
        error_code: node.error_code,
        ..
    };
    let hi = core::nest_lookup(g_h2_edge_hdr_bufs[..], node.header_h);
    let ev_idx = ev_h.slot_idx;
    if hi >= 0 && hi < g_h2_edge_hdr_bufs.len && ev_idx >= 0 && ev_idx < g_h2_edge_events.len {
        let hb .= g_h2_edge_hdr_bufs[hi].value;
        slot.ev_hdr_h = node.header_h;
        g_h2_edge_events[ev_idx].value.header_h = core::NestHandle { .. };
        out_ev.headers = http::HeaderView { entries: hb.entries[..], raw: hb.raw[..] };
    }
    guard stage_edge_event_data(slot, out_ev.data) else { return false; }
    committed = true;
    return true;
}

fn sum_edge_resp_entries_size(
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> i64 {
    var total: i64 = 0;
    let overhead = rfc::HPACK_ENTRY_OVERHEAD as i64;
    for &e in entries {
        let raw_name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
        let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
        let in_conn = http::entries_have_connection_token(
            headers.entries[..], headers.raw_buf[..], spill_raw, raw_name,
        ) || http::entries_have_connection_token(
            spill_entries, headers.raw_buf[..], spill_raw, raw_name,
        );
        if (raw_name.len > 0 && raw_name[0] == ':') || is_forbidden_h2_field(raw_name) || in_conn {
            continue;
        }
        total += raw_name.len + val.len + overhead;
    }
    return total;
}

// Computes the RFC 7541 Section 4.1 uncompressed header list size across stack + spill outbound response headers.
fn calc_edge_resp_header_list_size_slices(
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    is_trailer:    bool = false,
) -> u64 {
    // ":status" (7) + 3-digit code (3) + HPACK_ENTRY_OVERHEAD (32) applies only to response HEADERS, not trailers.
    let pseudo_sz: i64 = if is_trailer { 0 } else { 42 };
    let stack_sz = sum_edge_resp_entries_size(headers.entries[..], headers, spill_entries, spill_raw);
    let spill_sz = sum_edge_resp_entries_size(spill_entries, headers, spill_entries, spill_raw);
    return (pseudo_sz + stack_sz + spill_sz) as u64;
}

fn validate_edge_send_headers_slices(
    slot:          const H2EdgeSlot&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
) -> bool {
    guard !slot.conn_failed && stream_id > 0 && (stream_id & 1) == 1 else { return false; }
    guard status_code >= 100 && status_code <= 599 && status_code != 101 else { return false; }
    guard !(end_stream && status_code < 200) else { return false; }

    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else { return false; }
    // RFC 9113 Section 8.1: Reject duplicate final response HEADERS and 1xx responses after final headers.
    guard !slot.conn.streams[s_idx].response_headers_sent else { return false; }
    let st = slot.conn.streams[s_idx].state;
    guard st == StreamState.Open || st == StreamState.HalfClosedRemote else { return false; }
    guard s_idx < 128 else { return false; }
    guard !(end_stream && (slot.stream_tx_fifo[s_idx].head >= 0 || slot.stream_tx_end[s_idx])) else {
        return false;
    }
    if slot.has_peer_max_header_list_size {
        let list_sz = calc_edge_resp_header_list_size_slices(headers, spill_entries, spill_raw, false);
        let max_sz: u64 = slot.peer_max_header_list_size;
        guard list_sz <= max_sz else { return false; }
    }
    return true;
}

fn h2_edge_send_headers_slices(
    sess:          H2EdgeSession&,
    stream_id:     u32,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    end_stream:    bool,
) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard validate_edge_send_headers_slices(
        slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
    ) else {
        return false;
    }

    return encode_and_emit_edge_headers(
        slot, stream_id, status_code, headers, spill_entries, spill_raw, end_stream,
    );
}

fn h2_edge_send_trailers_slices(
    sess:          H2EdgeSession&,
    stream_id:     u32,
    trailers:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 && (stream_id & 1) == 1 else { return false; }
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else { return false; }
    let st .= slot.conn.streams[s_idx];
    guard st.response_headers_sent &&
          (st.state == StreamState.Open || st.state == StreamState.HalfClosedRemote) &&
          s_idx < 128 && slot.stream_tx_fifo[s_idx].head < 0 && !slot.stream_tx_end[s_idx] else {
        return false;
    }
    if slot.has_peer_max_header_list_size {
        let list_sz = calc_edge_resp_header_list_size_slices(trailers, spill_entries, spill_raw, true);
        let max_sz: u64 = slot.peer_max_header_list_size;
        guard list_sz <= max_sz else { return false; }
    }
    return encode_and_emit_edge_trailers(slot, stream_id, trailers, spill_entries, spill_raw);
}

// Encodes and queues HTTP/2 response HEADERS (+ CONTINUATION if exceeding peer max frame size) on `stream_id`.
fn h2_edge_send_headers(
    sess:        H2EdgeSession&,
    stream_id:   u32,
    status_code: i32,
    headers:     const http::HeaderMap&,
    end_stream:  bool,
) -> bool {
    return h2_edge_send_headers_slices(
        sess, stream_id, status_code, headers, headers.entries[..0], "", end_stream,
    );
}

// Encodes and queues up to 64 KiB HTTP/2 response HEADERS + CONTINUATION from `headers` + `arena` on `stream_id`.
fn h2_edge_send_headers_spill(
    sess:        H2EdgeSession&,
    stream_id:   u32,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    end_stream:  bool,
) -> bool {
    return h2_edge_send_headers_slices(
        sess, stream_id, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], end_stream,
    );
}

// Encodes and queues final HTTP/2 response trailers (`END_STREAM | END_HEADERS`) on `stream_id`.
fn h2_edge_send_trailers(
    sess:      H2EdgeSession&,
    stream_id: u32,
    trailers:  const http::HeaderMap&,
) -> bool {
    return h2_edge_send_trailers_slices(
        sess, stream_id, trailers, trailers.entries[..0], "",
    );
}

// Encodes and queues final HTTP/2 response trailers from `trailers` + `arena` on `stream_id`.
fn h2_edge_send_trailers_spill(
    sess:      H2EdgeSession&,
    stream_id: u32,
    trailers:  const http::HeaderMap&,
    arena:     const http::OverflowArena&,
) -> bool {
    return h2_edge_send_trailers_slices(
        sess, stream_id, trailers, arena.spill_entries[..], arena.spill_raw[..],
    );
}

const H2_EDGE_CTRL_HEADROOM: i64 = 4096;

fn send_edge_zero_data(slot: H2EdgeSlot&, stream_id: u32, end_stream: bool) -> i64, bool {
    guard end_stream else { return 0, true; }
    let min_needed = goose_core::add_sat_i64(H2_EDGE_CTRL_HEADROOM, rfc::H2_FRAME_HEADER_LEN);
    guard goose_core::sub_sat_i64(H2_EDGE_WIRE_OUT_CAP, edge_wire_out_len(slot)) >= min_needed else {
        return 0, false;
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, rfc::H2_FLAG_END_STREAM, stream_id, "") else {
        return 0, false;
    }
    close_local_stream(slot.conn, stream_id);
    return 0, true;
}

fn send_edge_data_loop(
    slot:       H2EdgeSlot&,
    s_idx:      i32,
    stream_id:  u32,
    data:       const u8[:],
    quota:      i64,
    end_stream: bool,
) -> i64 {
    guard s_idx >= 0 && s_idx < slot.conn.streams.len else { return 0; }
    let def_mf:  i64 = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    let peer_mf: i64 = slot.conn.peer_max_frame_size;
    let max_frame = max(def_mf, peer_mf);
    let min_needed = H2_EDGE_CTRL_HEADROOM + rfc::H2_FRAME_HEADER_LEN;
    let limit = min(data.len, quota);
    var sent: i64 = 0;
    while sent < limit {
        let cur_sent = sent;
        guard cur_sent >= 0 && cur_sent < data.len else { break; }
        let avail_wire = H2_EDGE_WIRE_OUT_CAP - edge_wire_out_len(slot);
        guard avail_wire > min_needed else { break; }
        let chunk = min(limit - cur_sent, min(max_frame, avail_wire - min_needed));
        guard chunk > 0 else { break; }
        let next_sent = min(max(cur_sent + chunk, cur_sent), data.len);
        guard next_sent >= cur_sent && next_sent <= data.len else { break; }
        let flags: u8 = if end_stream && next_sent == data.len { rfc::H2_FLAG_END_STREAM } else { 0 };
        let frame_data = data[cur_sent..next_sent];
        guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, frame_data) else {
            break;
        }
        sent = next_sent;
        slot.conn.conn_send_window -= chunk;
        guard s_idx >= 0 && s_idx < slot.conn.streams.len else { break; }
        slot.conn.streams[s_idx].send_window -= chunk;
    }
    return sent;
}

inline fn finalize_tx_chunk_advance(slot: H2EdgeSlot&, s_idx: i32, next_off: i64, buf_len: i64) {
    if next_off >= buf_len {
        let popped_h, ok_pop = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
        if ok_pop { free_edge_tx_chunk(popped_h); }
        slot.stream_tx_off[s_idx] = 0;
    } else {
        slot.stream_tx_off[s_idx] = next_off;
    }
}

inline fn emit_single_tx_chunk(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    let head = slot.stream_tx_fifo[s_idx].head as i64;
    guard head >= 0 && head < g_h2_edge_tx_chunks.len else { return 0; }
    let ch .= g_h2_edge_tx_chunks[head].value;
    let off = slot.stream_tx_off[s_idx];
    let next_off = off + allowed;
    guard off >= 0 && allowed >= 0 && next_off >= off && next_off <= ch.buf.len else { return 0; }
    let is_last = next_off == ch.buf.len && g_h2_edge_tx_chunks[head].next_idx < 0;
    let flags: u8 = if is_last && slot.stream_tx_end[s_idx] { rfc::H2_FLAG_END_STREAM } else { 0 };
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, ch.buf[off..next_off]) else {
        return 0;
    }
    finalize_tx_chunk_advance(slot, s_idx, next_off, ch.buf.len);
    if (flags & rfc::H2_FLAG_END_STREAM) != 0 {
        slot.stream_tx_end[s_idx] = false;
        close_local_stream(slot.conn, stream_id);
    }
    return allowed;
}

// Defense(h2-spanned-tx-txn): Gathers bytes non-destructively before `append_edge_frame` and
// pops/advances FIFO chunks only on success so a wire-out failure never drops queued body bytes.
fn emit_spanned_tx_chunks(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    g_h2_edge_tx_scratch.clear();
    defer { g_h2_edge_tx_scratch.clear(); };
    var left = allowed;
    var c_idx = slot.stream_tx_fifo[s_idx].head as i64;
    var cur_off = slot.stream_tx_off[s_idx];
    var chunks_to_pop: i64 = 0;
    var final_off = cur_off;
    var queue_will_empty = false;
    let tx_chunks_len = g_h2_edge_tx_chunks.len;
    while left > 0 && c_idx >= 0 && c_idx < tx_chunks_len {
        let cur .= g_h2_edge_tx_chunks[c_idx].value;
        guard cur_off >= 0 && cur_off < cur.buf.len else { break; }
        let take = min(left, cur.buf.len - cur_off);
        let end_off = cur_off + take;
        guard take > 0 && end_off >= cur_off && end_off <= cur.buf.len else { break; }
        g_h2_edge_tx_scratch.append(cur.buf[cur_off..end_off]);
        left -= take;
        if end_off >= cur.buf.len {
            chunks_to_pop += 1;
            final_off = 0;
            let nxt = g_h2_edge_tx_chunks[c_idx].next_idx as i64;
            if nxt < 0 {
                queue_will_empty = true;
                break;
            }
            c_idx = nxt;
            cur_off = 0;
        } else {
            final_off = end_off;
            break;
        }
    }
    let flags: u8 = if queue_will_empty && slot.stream_tx_end[s_idx] { rfc::H2_FLAG_END_STREAM } else { 0 };
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, g_h2_edge_tx_scratch[..]) else {
        return 0;
    }
    for _ in chunks_to_pop {
        let popped_h, ok_pop = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
        if ok_pop { free_edge_tx_chunk(popped_h); }
    }
    slot.stream_tx_off[s_idx] = final_off;
    if (flags & rfc::H2_FLAG_END_STREAM) != 0 {
        slot.stream_tx_end[s_idx] = false;
        close_local_stream(slot.conn, stream_id);
    }
    return g_h2_edge_tx_scratch.len;
}

fn emit_scheduled_stream_bytes(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    guard s_idx >= 0 && s_idx < 128 && allowed > 0 else { return 0; }
    let head = slot.stream_tx_fifo[s_idx].head as i64;
    guard head >= 0 && head < g_h2_edge_tx_chunks.len else { return 0; }
    let rem_first = goose_core::sub_sat_i64(g_h2_edge_tx_chunks[head].value.buf.len, slot.stream_tx_off[s_idx]);
    if allowed <= rem_first {
        return emit_single_tx_chunk(slot, s_idx, stream_id, allowed);
    }
    return emit_spanned_tx_chunks(slot, s_idx, stream_id, allowed);
}

fn flush_edge_scheduled_writes(slot: H2EdgeSlot&) -> i64 {
    guard !slot.conn_failed && slot.queued_tx_bytes > 0 else { return 0; }
    let min_needed = H2_EDGE_CTRL_HEADROOM + rfc::H2_FRAME_HEADER_LEN;
    guard H2_EDGE_WIRE_OUT_CAP > min_needed else { return 0; }
    let wire_limit = H2_EDGE_WIRE_OUT_CAP - min_needed;
    var total_flushed: i64 = 0;
    while slot.queued_tx_bytes > 0 {
        let cur_len = edge_wire_out_len(slot);
        guard cur_len < wire_limit else { break; }
        let avail_wire = wire_limit - cur_len;
        let max_chunk = min(avail_wire as u32, slot.conn.peer_max_frame_size);
        let sid, allowed, ok = schedule_next_write(slot.conn, max_chunk);
        guard ok && allowed > 0 else { break; }
        let s_idx, found = find_stream_idx(slot.conn, sid);
        guard found else { break; }
        let written = emit_scheduled_stream_bytes(slot, s_idx, sid, allowed);
        guard written > 0 else { break; }
        slot.queued_tx_bytes = if written < slot.queued_tx_bytes { slot.queued_tx_bytes - written } else { 0 };
        total_flushed += written;
    }
    return total_flushed;
}

// Emits up to the minimum of connection window, stream window, peer max frame size, and wire space.
// Returns `(accepted, true)` on send or flow-control pause (`0`), or `(0, false)` on closed state
// or when a zero-length `end_stream` frame cannot fit in `wire_out`.
//
// Example:
//   stream send window = 1000, data.len = 2500, end_stream = true
//   returns: accepted = 1000, ok = true (END_STREAM withheld until remaining 1500 bytes are sent)
fn h2_edge_send_data(
    sess:       H2EdgeSession&,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0, false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 else { return 0, false; }

    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else { return 0, false; }
    let st = slot.conn.streams[s_idx].state;
    guard (st == StreamState.Open || st == StreamState.HalfClosedRemote) &&
          s_idx < 128 && slot.stream_tx_fifo[s_idx].head < 0 && !slot.stream_tx_end[s_idx] else {
        return 0, false;
    }
    guard data.len > 0 else { return send_edge_zero_data(slot, stream_id, end_stream); }

    let quota = compute_stream_send_quota(slot.conn, stream_id);
    guard quota > 0 else { return 0, true; }

    let sent = send_edge_data_loop(slot, s_idx, stream_id, data, quota, end_stream);
    if end_stream && sent == data.len {
        close_local_stream(slot.conn, stream_id);
    } else if sent > 0 {
        sync_stream_urgency_node(slot.conn, s_idx);
    }
    return sent, true;
}

fn queue_stream_tx_chunks(
    slot:       H2EdgeSlot&,
    s_idx:      i32,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    guard data.len > 0 else {
        if end_stream {
            if slot.stream_tx_fifo[s_idx].head < 0 {
                return send_edge_zero_data(slot, stream_id, true);
            }
            slot.stream_tx_end[s_idx] = true;
        }
        return 0, true;
    }
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        let take = min(data.len - off, H2_EDGE_EV_DATA_CAP);
        let end_off = off + take;
        guard take > 0 && end_off >= off && end_off <= data.len else { break; }
        let c_h = alloc_edge_tx_chunk(data[off..end_off]);
        guard c_h.generation != 0 else { break; }
        let _ = core::nest_fifo_push(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx], c_h);
        off = end_off;
    }
    guard off > 0 else { return 0, true; }
    if end_stream && off == data.len {
        slot.stream_tx_end[s_idx] = true;
    }
    slot.queued_tx_bytes = goose_core::add_sat_i64(slot.queued_tx_bytes, off);
    let _ = enqueue_stream_send_bytes(slot.conn, stream_id, off as u32);
    return off, true;
}

// Queues outbound DATA into the RFC 9218 per-stream scheduler for priority-ordered wire emission.
fn h2_edge_queue_data(
    sess:       H2EdgeSession&,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0, false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 else { return 0, false; }
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < 128 && s_idx < slot.conn.streams.len else { return 0, false; }
    let st = slot.conn.streams[s_idx].state;
    guard (st == StreamState.Open || st == StreamState.HalfClosedRemote) && !slot.stream_tx_end[s_idx] else {
        return 0, false;
    }
    return queue_stream_tx_chunks(slot, s_idx, stream_id, data, end_stream);
}

// Flushes queued outbound DATA frames using the RFC 9218 urgency scheduler into `wire_out`.
fn h2_edge_flush_writes(sess: H2EdgeSession&) -> i64 {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0; }
    return flush_edge_scheduled_writes(g_h2_edge_slots[idx].value);
}

// Emits a RST_STREAM frame and closes the local stream state (RFC 9113 Section 6.4).
fn h2_edge_reset_stream(sess: H2EdgeSession&, stream_id: u32, error_code: u32) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 && (stream_id & 1) == 1 else { return false; }
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found || h2_internal::is_closed_stream_id(slot.conn, stream_id) else { return false; }
    guard emit_edge_rst_stream(slot, stream_id, error_code) else { return false; }
    if found {
        clear_stream_tx_queue(slot, s_idx);
    }
    reset_stream(slot.conn, stream_id);
    return true;
}

// Emits a PING frame (`ack` sets ACK bit) on stream 0 (RFC 9113 Section 6.7).
fn h2_edge_send_ping(sess: H2EdgeSession&, opaque_data: u64, ack: bool = false) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed else { return false; }
    return emit_edge_ping(slot, opaque_data, ack);
}

// Defense(h2-settings-server-push): Validates outbound SETTINGS as receiver-is-client so a
// server never emits SETTINGS_ENABLE_PUSH=1 (RFC 9113 §6.5.2); removing causes peer GOAWAY.
inline fn is_supported_edge_send_setting(st: const H2Setting&) -> bool {
    if validate_settings_parameter(st.id, st.value, true) != rfc::H2_ERR_NO_ERROR {
        return false;
    }
    if st.id == rfc::H2_SETTING_MAX_FRAME_SIZE &&
       st.value > H2_EDGE_WIRE_IN_CAP - rfc::H2_FRAME_HEADER_LEN {
        return false;
    }
    if st.id == rfc::H2_SETTING_HEADER_TABLE_SIZE && st.value > HPACK_MAX_ARENA_BYTES {
        return false;
    }
    return true;
}

inline fn apply_or_defer_edge_setting(
    slot:    H2EdgeSlot&,
    st:      const H2Setting&,
    pending: H2PendingSettingsEntry&,
) {
    if st.id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        let eff = min(st.value, H2_EDGE_MAX_STREAMS);
        if eff >= slot.conn.max_concurrent_streams {
            slot.conn.max_concurrent_streams = eff;
        } else {
            pending.has_max_concurrent = true;
            pending.max_concurrent = eff;
        }
    } else if st.id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        if st.value >= slot.conn.local_max_frame_size {
            slot.conn.local_max_frame_size = st.value;
        } else {
            pending.has_max_frame_size = true;
            pending.max_frame_size = st.value;
        }
    } else if st.id == rfc::H2_SETTING_MAX_HEADER_LIST_SIZE {
        let eff = min(st.value, H2_EDGE_MAX_HEADER_LIST);
        if eff >= slot.conn.max_header_list_size {
            slot.conn.max_header_list_size = eff;
        } else {
            pending.has_max_header_list_size = true;
            pending.max_header_list_size = eff;
        }
    } else if st.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        let new_w = st.value as i64;
        if new_w >= slot.conn.local_initial_window_size {
            apply_local_initial_window_size(slot.conn, new_w);
        } else {
            pending.has_initial_window = true;
            pending.initial_window = new_w;
        }
    } else if st.id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let new_sz = st.value as u64;
        if new_sz >= slot.conn.hpack_dec.max_allowed_size {
            slot.conn.hpack_dec.max_allowed_size = new_sz;
        } else {
            pending.has_header_table_size = true;
            pending.header_table_size = new_sz;
        }
    } else if st.id == rfc::H2_SETTING_ENABLE_CONNECT_PROTO {
        if st.value >= slot.conn.enable_connect_protocol {
            slot.conn.enable_connect_protocol = st.value;
        } else {
            pending.has_enable_connect = true;
            pending.enable_connect = st.value;
        }
    } else if st.id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES {
        pending.has_no_rfc7540_prio = true;
        pending.no_rfc7540_prio = st.value != 0;
    }
}

// Validates and emits a non-ACK SETTINGS frame, updating matching server-side connection limits (RFC 9113 Section 6.5).
fn h2_edge_send_settings(sess: H2EdgeSession&, settings: const H2Setting[:]) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && slot.pending_settings.len < slot.pending_settings.cap else { return false; }
    var p: u8[>..] = [];
    for &st in settings {
        guard is_supported_edge_send_setting(st) else { return false; }
        p.append_u16_be(st.id);
        p.append_u32_be(st.value);
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_NONE, 0, p[..]) else {
        return false;
    }
    var pending = H2PendingSettingsEntry { active: true, .. };
    for &st in settings {
        apply_or_defer_edge_setting(slot, st, pending);
    }
    let _ = slot.pending_settings.try_push(pending);
    return true;
}

// Phase 1 of graceful shutdown: emits GOAWAY(2^31-1) + PING(shutdown_ping_opaque) while accepting in-flight streams.
fn h2_edge_begin_graceful_shutdown(sess: H2EdgeSession&, error_code: u32 = 0) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && !slot.conn.goaway_sent else { return false; }
    if slot.conn.shutdown_notice_sent {
        return true;
    }
    let mark = edge_wire_out_len(slot);
    var committed = false;
    defer if !committed {
        let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
        if wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len {
            g_h2_edge_wire_outs[wo_idx].value.buf.resize(mark);
        }
        if mark == 0 {
            release_edge_wire_out(slot);
        }
    };
    guard emit_edge_goaway_with_id(slot, 0x7FFFFFFF, error_code, false) else { return false; }
    guard emit_edge_ping(slot, slot.conn.shutdown_ping_opaque, false) else { return false; }
    slot.conn.shutdown_notice_sent = true;
    slot.shutdown_error_code = error_code;
    committed = true;
    return true;
}

// Phase 2 of graceful shutdown: emits final GOAWAY carrying `last_peer_stream_id` (RFC 9113 Section 6.8).
fn h2_edge_finish_graceful_shutdown(sess: H2EdgeSession&, error_code: u32 = 0) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed else { return false; }
    if slot.conn.goaway_sent {
        return true;
    }
    return emit_edge_goaway(slot, error_code);
}

// Emits a GOAWAY frame carrying the highest peer-initiated stream ID processed (RFC 9113 Section 6.8).
fn h2_edge_send_goaway(sess: H2EdgeSession&, error_code: u32) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    return emit_edge_goaway(g_h2_edge_slots[idx].value, error_code);
}

// Drains all queued outbound HTTP/2 wire bytes from `sess` into `out_wire`, returning byte count copied.
fn h2_edge_drain_wire(sess: H2EdgeSession&, out_wire: u8[>..]&) -> i64 {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0; }
    let slot .= g_h2_edge_slots[idx].value;
    if slot.queued_tx_bytes > 0 {
        let _ = flush_edge_scheduled_writes(slot);
    }
    let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
    guard wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len else { return 0; }
    let buf .= g_h2_edge_wire_outs[wo_idx].value.buf;
    let n = buf.len;
    guard n > 0 else {
        release_edge_wire_out(slot);
        return 0;
    }
    out_wire.append(buf[..]);
    release_edge_wire_out(slot);
    while slot.queued_control_acks > 0 {
        ack_control_frame_flushed(slot.conn);
        slot.queued_control_acks -= 1;
    }
    return n;
}
