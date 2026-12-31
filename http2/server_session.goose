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
import .edge_session_state;
import .edge_session_frames;
import .edge_session_ingress;
import .edge_session_outbound;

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
