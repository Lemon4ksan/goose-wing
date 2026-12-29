// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/3 Edge Server Session (Pooled 64 KiB Header Sections) ===
//
// Module map:
//   events -> H3EdgeEvent / H3EdgeEventView / h3_edge_poll_event[_spill,_view]
//   encode -> h3_edge_encode_response_headers[_spill]
//   pool   -> H3EdgeSession / ensure_h3_uni_bufs / release_h3_uni_bufs / alloc_h3_chunk
//
// Usage:
//   var ev = http3::H3EdgeEvent { .. };
//   let got = http3::h3_edge_poll_event(sess, ev);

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

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

const H3_EDGE_DATA_CHUNK_CAP:                u64 = 16384;
const H3_EDGE_HDR_SECTION_CAP:               u64 = 65536;
const H3_EDGE_CTRL_BUF_CAP:                  u64 = 1024;
const H3_EDGE_MAX_SETTINGS_PAYLOAD:          u64 = 256;
const H3_EDGE_COOKIE_BUF_CAP:                u64 = 65535;
const H3_EDGE_MAX_HEADER_ENTRIES:            i64 = 512;
const H3_EDGE_MAX_RETAINED_STREAMS:          i64 = 128;
const H3_EDGE_MAX_UNI_PENDING:               i64 = 16;
const H3_EDGE_MAX_IGNORED_UNI:               i64 = 1024;
const H3_EDGE_MAX_BLOCKED_BYTES_PER_STREAM:  u64 = 65536;
const H3_EDGE_QPACK_DEFAULT_CAP:             u64 = 4096;
const H3_EDGE_QPACK_DEFAULT_BLOCKED:         u32 = 16;
const H3_EDGE_FIELD_OVERHEAD:                u64 = 32;
const H3_EDGE_STATUS_FIELD_OVERHEAD:         u64 = 39;
const H3_EDGE_STATUS_MIN:                    i32 = 100;
const H3_EDGE_STATUS_MAX:                    i32 = 599;
const H3_EDGE_VARINT_MAX_HEADER_BYTES:       i64 = 16;
const H3_EDGE_MAX_QUEUED_EVENTS_PER_SESSION: i64 = 1024;
const H3_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION: i64 = 128;
const H3_EDGE_MAX_GLOBAL_EVENTS:             i64 = 65536;
const H3_EDGE_MAX_GLOBAL_CHUNKS:             i64 = 4096;
const H3_EDGE_MAX_GLOBAL_HDR_BUFS:           i64 = 4096;
const H3_EDGE_MAX_GLOBAL_HDR_ACCUMS:         i64 = 4096;
const H3_EDGE_TINY_DATA_THRESHOLD:           u64 = 16;
const H3_EDGE_TINY_DATA_BURST:               u64 = 2048;
const H3_EDGE_TINY_DATA_RATE:                u64 = 512;

// Kind tag for events delivered by the HTTP/3 server session queue (`H3EdgeEvent` /
// `H3EdgeEventView`). Differs from `http2::H2EdgeEventKind` in field semantics: `GoAway` sets
// `error_code = 0` (HTTP/3 `GOAWAY` carries no error code on the wire), and `StreamReset` sets
// `end_stream = true` (H2 sets `false`). `ProtocolError` is fatal and bypasses the per-session
// event queue cap. Defaults to `None` when no event is pending.
enum H3EdgeEventKind {
    // No event available (empty poll result or default struct value).
    None,
    // Request headers decoded for `stream_id`; `end_stream` is true if no body frames follow.
    RequestHead,
    // Inbound `DATA` chunk queued for `stream_id`; `data` holds the payload slice.
    RequestData,
    // Stream closed remotely: trailing `HEADERS` (with headers) or FIN after body/trailers.
    RequestEnd,
    // Stream reset (or rejected locally with stream error); `end_stream` is true, `error_code` set.
    StreamReset,
    // Peer sent `GOAWAY`; `stream_id` holds the GOAWAY ID and `error_code` is always 0.
    GoAway,
    // Fatal connection error; `error_code` holds the `H3_ERR_*` code (bypasses queue cap).
    ProtocolError,
}

struct H3EdgeEvent {
    kind:       H3EdgeEventKind = H3EdgeEventKind.None,
    stream_id:  u64             = 0,
    headers:    http::HeaderMap = http::HeaderMap { .. },
    data:       const u8[:]     = "",
    end_stream: bool            = false,
    error_code: u64             = 0,
}

struct H3EdgeEventView {
    kind:       H3EdgeEventKind  = H3EdgeEventKind.None,
    stream_id:  u64              = 0,
    headers:    http::HeaderView = http::HeaderView { .. },
    data:       const u8[:]      = "",
    end_stream: bool             = false,
    error_code: u64              = 0,
}

struct H3EdgeHdrBuf {
    entries: http::HeaderEntry[..512] = [],
    raw:     u8[..65536]              = [],
}

struct H3EdgeSession {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

// Incremental frame receive stage for an edge HTTP/3 bidirectional stream slot.
// Mirrors `H3BidiRxStage` in `http3/types.goose` (same four stages; `ReadHeadersPayload` and
// `ReadDataPayload` appear in swapped declaration order).
enum H3EdgeBidiStage {
    // Accumulating `(frame_type, payload_len)` varint bytes in the stream header buffer.
    ReadHeader,
    // Buffering `HEADERS` QPACK field-section bytes until the full payload arrives.
    ReadHeadersPayload,
    // Streaming `DATA` frame payload bytes into queued event chunks.
    ReadDataPayload,
    // Draining and discarding payload bytes of an unrecognized extension frame type.
    SkipUnknownPayload,
}

// Incremental frame receive stage for the peer HTTP/3 control stream in `http3/server_session.goose`.
// Mirrors `H3CtrlRxStage` in `http3/types.goose`.
enum H3EdgeCtrlStage {
    // Accumulating `(frame_type, payload_len)` varint bytes for the next control frame.
    ReadHeader,
    // Buffering a known control frame payload (`SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`, `CANCEL_PUSH`).
    ReadPayload,
    // Draining and discarding payload bytes of an unrecognized control frame type.
    SkipUnknownPayload,
}

// HTTP message-level phase tracked per bidirectional request stream in `H3EdgeStreamSlot.msg_phase`.
// Advances monotonically from `ExpectHeaders` to `ReadingBody` to `ExpectEofAfterTrailers`.
enum H3EdgeMsgPhase {
    // Initial state: awaiting the request `HEADERS` frame (any `DATA` is unexpected).
    ExpectHeaders,
    // Request headers received; accepts `DATA` frames or a trailing `HEADERS` frame.
    ReadingBody,
    // Trailing `HEADERS` frame received; only stream FIN is accepted (further frames fail).
    ExpectEofAfterTrailers,
}

// Role of a decoded QPACK header section inside `http3/server_session.goose`.
// Distinct from `h3_internal::H3ExtraHeaderRole` (which tags outbound extra headers).
enum H3EdgeSectionRole {
    // Initial request header section (`PseudoHeaders.is_trailer = false`).
    Request,
    // Trailing header section (`PseudoHeaders.is_trailer = true`; forbids pseudo-headers/CL).
    Trailers,
}

// Explicit stream-end flag replacing a raw `bool` parameter on internal H3 edge feed helpers
// (Rule 3: no consecutive `bool` parameters).
enum H3EdgeEndFlag {
    // More bytes may still arrive on this QUIC stream (FIN not set).
    Open,
    // Caller signaled QUIC FIN at the end of this chunk.
    Fin,
}

// Result of one incremental step reading an HTTP/3 varint frame header in `server_session.goose`.
// Mirrors `h3_internal::H3VarintHdrReadState` (same states, different declaration order:
// `Ready, NeedMore, Error` vs `NeedMore, Ready, Error`).
enum H3HdrReadState {
    // Complete `(frame_type, payload_len)` varints decoded; `pos` points to payload start.
    Ready,
    // Partial varint bytes buffered; keep feeding bytes (or fail on FIN).
    NeedMore,
    // Bounds violation, malformed varint, or header buffer reached 16 B without finishing.
    Error,
}

struct H3EdgeUniPending {
    in_use:    bool     = false,
    stream_id: u64      = 0,
    buf:       u8[..16] = [],
}

struct H3EdgeIgnoredUni {
    next_idx:  i64 = -1,
    stream_id: u64 = 0,
}

struct H3EdgeChunk {
    next_chunk: i64         = -1,
    buf:        u8[..16384] = [],
}

struct H3EdgeHdrAccum {
    buf: u8[..65536] = [],
}

struct H3EdgeUniBufs {
    ctrl_payload_buf: u8[..1024] = [],
    qenc_rx_buf:      u8[..4096] = [],
    qdec_rx_buf:      u8[..1024] = [],
    qenc_tx_buf:      u8[..4096] = [],
    qdec_tx_buf:      u8[..1024] = [],
}

struct H3EdgeQueuedEvent {
    kind:       H3EdgeEventKind = H3EdgeEventKind.None,
    stream_id:  u64             = 0,
    hdr_idx:    i64             = -1,
    chunk_idx:  i64             = -1,
    end_stream: bool            = false,
    error_code: u64             = 0,
}

struct H3EdgeStreamSlot {
    next_stream:             i64             = -1,
    stream_id:               u64             = 0,
    stage:                   H3EdgeBidiStage = H3EdgeBidiStage.ReadHeader,
    msg_phase:               H3EdgeMsgPhase  = H3EdgeMsgPhase.ExpectHeaders,
    hdr_buf:                 u8[..16]        = [],
    hdr_accum_idx:           i64             = -1,
    frame_remaining:         u64             = 0,
    empty_streak:            u32             = 0,
    has_content_length:      bool            = false,
    expected_content_length: u64             = 0,
    body_bytes_received:     u64             = 0,
    blocked_on_qpack:        bool            = false,
    blocked_is_trailers:     bool            = false,
    blocked_has_fin:         bool            = false,
    blocked_head:            i64             = -1,
    blocked_tail:            i64             = -1,
    blocked_bytes:           u64             = 0,
    deferred_trailers_idx:   i64             = -1,
    is_connect:              bool            = false,
    connect_tunnel_open:     bool            = false,
    errored:                 bool            = false,
    finished:                bool            = false,
}

struct H3EdgeSlot {
    conn_failed:            bool            = false,
    has_peer_ctrl:          bool            = false,
    peer_ctrl_stream_id:    u64             = 0,
    has_peer_qenc:          bool            = false,
    peer_qenc_stream_id:    u64             = 0,
    has_peer_qdec:          bool            = false,
    peer_qdec_stream_id:    u64             = 0,
    peer_settings_received: bool            = false,
    peer_settings:          rfc::H3Settings = rfc::H3Settings { .. },
    local_settings:         rfc::H3Settings = rfc::H3Settings { .. },
    peer_goaway_seen:       bool            = false,
    peer_goaway_id:         u64             = 0,
    has_max_push_id:        bool            = false,
    max_push_id:            u64             = 0,
    ctrl_stage:             H3EdgeCtrlStage = H3EdgeCtrlStage.ReadHeader,
    ctrl_hdr_buf:           u8[..16]        = [],
    ctrl_frame_type:        u64             = 0,
    ctrl_remaining:         u64             = 0,
    ctrl_empty_streak:      u32             = 0,
    ctrl_glitch_count:      u32             = 0,
    // Uni/QPACK/control buffers and polled event views live in lazy Nest slabs (101,376 B -> 48 B inline).
    uni_bufs_h:              core::NestHandle       = core::NestHandle { .. },
    pending_qpack_acks:      u64[..16]              = [],
    pending_qpack_ack_rics:  u64[..16]              = [],
    pending_qpack_cancels:   u64[..16]              = [],
    qpack_dec_acked_count:   u64                    = 0,
    allow_dynamic_qpack_enc: bool                   = false,
    qpack_enc_activated:     bool                   = false,
    uni_pending:             H3EdgeUniPending[..16] = [],
    ignored_uni_head:        i64                    = -1,
    ignored_uni_count:       i64                    = 0,
    qpack_dec_table:         QpackTable             = QpackTable { .. },
    qpack_enc_table:         QpackTable             = QpackTable { .. },
    stream_head:             i64                    = -1,
    stream_count:            i64                    = 0,
    reset_bidi_ids:          u64[..128]             = [],
    has_reset_bidi_floor:    bool                   = false,
    reset_bidi_floor:        u64                    = 0,
    ev_fifo:                 core::NestFifo         = core::NestFifo { .. },
    queued_events:           i64                    = 0,
    queued_data_chunks:      i64                    = 0,
    ev_data_h:               core::NestHandle       = core::NestHandle { .. },
    ev_hdr_h:                core::NestHandle       = core::NestHandle { .. },
    tls_sni:                 u8[..255]              = [],
    tiny_data_limiter: core::TokenBucket = core::TokenBucket {
        tokens:         H3_EDGE_TINY_DATA_BURST,
        burst:          H3_EDGE_TINY_DATA_BURST,
        rate_per_sec:   H3_EDGE_TINY_DATA_RATE,
        last_refill_ms: 0,
    },
}

var g_h3_edge_slots: core::NestSlot<H3EdgeSlot>[>..] = [];
var g_h3_edge_slots_fs = core::NestFreeState { .. };

var g_h3_edge_streams: core::NestSlot<H3EdgeStreamSlot>[>..] = [];
var g_h3_edge_streams_fs = core::NestFreeState { .. };

var g_h3_edge_events: core::NestSlot<H3EdgeQueuedEvent>[>..] = [];
var g_h3_edge_events_fs = core::NestFreeState { .. };

var g_h3_edge_hdr_bufs: core::NestSlot<H3EdgeHdrBuf>[>..] = [];
var g_h3_edge_hdr_bufs_fs = core::NestFreeState { .. };

var g_h3_edge_chunks: core::NestSlot<H3EdgeChunk>[>..] = [];
var g_h3_edge_chunks_fs = core::NestFreeState { .. };

var g_h3_edge_hdr_accums: core::NestSlot<H3EdgeHdrAccum>[>..] = [];
var g_h3_edge_hdr_accums_fs = core::NestFreeState { .. };

var g_h3_edge_ignored_uni: core::NestSlot<H3EdgeIgnoredUni>[>..] = [];
var g_h3_edge_ignored_uni_fs = core::NestFreeState { .. };

var g_h3_edge_uni_bufs: core::NestSlot<H3EdgeUniBufs>[>..] = [];
var g_h3_edge_uni_bufs_fs = core::NestFreeState { .. };

var g_h3_edge_replay_scratch: u8[..16384]     = [];
var g_h3_edge_cookie_scratch: u8[>..]         = [];
var g_h3_resp_qpack_scratch:  u8[>..]         = [];
var g_h3_resp_fields_scratch: u8[>..]         = [];
var g_h3_edge_dec_pseudo:     PseudoHeaders   = PseudoHeaders { .. };
var g_h3_edge_dec_map:        http::HeaderMap = http::HeaderMap { .. };
var g_h3_edge_dec_val:        u8[..8192]      = [];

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

fn is_valid_token_tchar(s: const u8[:]) -> bool {
    if s.len == 0 {
        return false;
    }
    for b in s {
        if !goose_core::is_tchar(b) {
            return false;
        }
    }
    return true;
}

fn validate_h3_connect_pseudo(slot: const H3EdgeSlot&, pseudo: const PseudoHeaders&) -> bool {
    if pseudo.has_protocol {
        // RFC 9114 Section 4.4: The CONNECT Method - Extended CONNECT requires enable_connect_protocol and token :protocol.
        if slot.local_settings.enable_connect_protocol == 0 {
            return false;
        }
        if !pseudo.has_scheme || !pseudo.has_path || !pseudo.has_authority {
            return false;
        }
        return is_valid_token_tchar(pseudo.protocol[..])
            && h3_internal::is_valid_uri_scheme(pseudo.scheme[..])
            && h3_internal::is_valid_h3_path_bytes(pseudo.path[..])
            && h3_internal::is_valid_authority_or_host(pseudo.authority[..]);
    }
    if pseudo.has_scheme || pseudo.has_path || !pseudo.has_authority {
        return false;
    }
    return h3_internal::is_valid_authority_or_host(pseudo.authority[..]);
}

fn validate_h3_request_pseudo(slot: const H3EdgeSlot&, pseudo: const PseudoHeaders&) -> bool {
    // RFC 9114 Section 4.3.1: Request Pseudo-Header Fields - Requests forbid :status.
    let method = pseudo.method[..];
    if pseudo.has_status || !pseudo.has_method || method.len == 0 {
        return false;
    }
    if !h3_internal::is_valid_http_method_token(method) {
        return false;
    }
    if method == "CONNECT" {
        return validate_h3_connect_pseudo(slot, pseudo);
    }
    // RFC 9220 Section 3: WebSockets Upgrade over HTTP/3 - Reject :protocol on non-CONNECT requests.
    if pseudo.has_protocol {
        return false;
    }
    let scheme = pseudo.scheme[..];
    let path = pseudo.path[..];
    if !pseudo.has_scheme || !pseudo.has_path || scheme.len == 0 || path.len == 0 {
        return false;
    }
    if !h3_internal::is_valid_uri_scheme(scheme) || !h3_internal::is_valid_h3_path_bytes(path) {
        return false;
    }
    if (path == "*" && method != "OPTIONS") || (path != "*" && path[0] != '/') {
        return false;
    }
    if pseudo.has_authority {
        let auth = pseudo.authority[..];
        return auth.len > 0 && h3_internal::is_valid_authority_or_host(auth);
    }
    return true;
}

fn append_h3_hdr_buf_entry(
    hdr_buf:      H3EdgeHdrBuf&,
    name:         const u8[:],
    val:          const u8[:],
    is_sensitive: bool,
) -> bool {
    guard hdr_buf.entries.len < H3_EDGE_MAX_HEADER_ENTRIES else { return false; };
    let trimmed = val.trim_lws();
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    let next_raw = goose_core::add_sat_i64(hdr_buf.raw.len, needed);
    guard next_raw <= (H3_EDGE_COOKIE_BUF_CAP as i64) else { return false; };
    let saved_len = hdr_buf.raw.len;
    guard hdr_buf.raw.try_append(name) else { return false; };
    let n_end = hdr_buf.raw.len;
    guard hdr_buf.raw.try_append(trimmed) else {
        hdr_buf.raw.resize(saved_len);
        return false;
    };
    let v_end = hdr_buf.raw.len;
    let flags: u8 = if is_sensitive { http::HEADER_FLAG_SENSITIVE } else { 0 };
    let ent, _wk, _h = http::make_header_entry(
        name,
        trimmed,
        saved_len as u16,
        n_end as u16,
        n_end as u16,
        v_end as u16,
        http::HEADER_SRC_STACK,
        flags,
    );
    guard hdr_buf.entries.try_push(ent) else {
        hdr_buf.raw.resize(saved_len);
        return false;
    };
    return true;
}

fn append_pseudo_headers_to_buf(pseudo: const PseudoHeaders&, out_buf: H3EdgeHdrBuf&) -> bool {
    guard append_h3_hdr_buf_entry(out_buf, ":method", pseudo.method[..], false) else { return false; };
    if pseudo.has_scheme {
        guard append_h3_hdr_buf_entry(out_buf, ":scheme", pseudo.scheme[..], false) else { return false; };
    }
    if pseudo.has_authority {
        guard append_h3_hdr_buf_entry(out_buf, ":authority", pseudo.authority[..], false) else { return false; };
    }
    if pseudo.has_path {
        guard append_h3_hdr_buf_entry(out_buf, ":path", pseudo.path[..], false) else { return false; };
    }
    if pseudo.has_protocol {
        guard append_h3_hdr_buf_entry(out_buf, ":protocol", pseudo.protocol[..], false) else { return false; };
    }
    return true;
}

fn validate_edge_req_host_or_cl(
    name:     const u8[:],
    val:      const u8[:],
    pseudo:   const PseudoHeaders&,
    st_idx:   i64,
    has_host: bool&,
) -> bool {
    if name == "host" {
        if has_host || val.len == 0 || !h3_internal::is_valid_authority_or_host(val) {
            return false;
        }
        has_host = true;
        return !pseudo.has_authority || val.eq_ascii_fold(pseudo.authority[..]);
    }
    if name == "content-length" {
        guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
        let st .= g_h3_edge_streams[st_idx].value;
        let cl_val, cl_ok = val.parse_u64_dec();
        if !cl_ok || (st.has_content_length && st.expected_content_length != cl_val) {
            return false;
        }
        st.has_content_length = true;
        st.expected_content_length = cl_val;
    }
    return true;
}

fn is_valid_edge_field_common(name: const u8[:], val: const u8[:]) -> bool {
    if name.len == 0 || name[0] == ':' || !http::is_valid_header_name_h2(name) {
        return false;
    }
    if h3_internal::has_ctl_chars(val) || h3_internal::is_forbidden_connection_header(name, val) {
        return false;
    }
    return !(name == "te" && val != "trailers");
}

fn validate_edge_req_field(
    name:     const u8[:],
    val:      const u8[:],
    pseudo:   const PseudoHeaders&,
    st_idx:   i64,
    has_host: bool&,
) -> bool {
    guard is_valid_edge_field_common(name, val) else { return false; }
    return validate_edge_req_host_or_cl(name, val, pseudo, st_idx, has_host);
}

fn coalesce_edge_cookie(val: const u8[:], cookie_buf: u8[>..]&, has_cookie: bool&) -> bool {
    // RFC 9114 Section 4.2.1: Field Compression - Coalesce split Cookie header fields with "; ".
    let sep_len: i64 = if has_cookie { 2 } else { 0 };
    let next_len = goose_core::add_sat_i64(cookie_buf.len, goose_core::add_sat_i64(sep_len, val.len));
    guard (next_len as u64) <= H3_EDGE_COOKIE_BUF_CAP else { return false; };
    if has_cookie {
        guard cookie_buf.try_append("; ") else { return false; };
    }
    guard cookie_buf.try_append(val) else { return false; };
    has_cookie = true;
    return true;
}

fn build_edge_request_entry_list(
    entries:          const http::HeaderEntry[:],
    raw_buf:          const u8[:],
    spill_raw:        const u8[:],
    pseudo:           const PseudoHeaders&,
    st_idx:           i64,
    out_buf:          H3EdgeHdrBuf&,
    has_host:         bool&,
    has_cookie:       bool&,
    cookie_sensitive: bool&,
) -> u64 {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw_buf, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw_buf, spill_raw, ent);
        let is_sens = http::is_sensitive(ent);
        guard validate_edge_req_field(name, val, pseudo, st_idx, has_host) else {
            return rfc::H3_ERR_MESSAGE_ERROR;
        };
        if name == "cookie" {
            if is_sens {
                cookie_sensitive = true;
            }
            guard coalesce_edge_cookie(val, g_h3_edge_cookie_scratch, has_cookie) else {
                return rfc::H3_ERR_EXCESSIVE_LOAD;
            };
            continue;
        }
        guard append_h3_hdr_buf_entry(out_buf, name, val, is_sens) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn build_edge_request_entries(
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    pseudo:        const PseudoHeaders&,
    st_idx:        i64,
    out_buf:       H3EdgeHdrBuf&,
    has_host:      bool&,
) -> u64 {
    g_h3_edge_cookie_scratch.clear();
    defer zero_clear(g_h3_edge_cookie_scratch);
    var has_cookie = false;
    var cookie_sensitive = false;

    let err1 = build_edge_request_entry_list(
        raw_hdrs.entries[..], raw_hdrs.raw_buf[..], spill_raw, pseudo, st_idx,
        out_buf, has_host, has_cookie, cookie_sensitive,
    );
    guard err1 == rfc::H3_ERR_NO_ERROR else { return err1; }
    if spill_entries.len > 0 {
        let err2 = build_edge_request_entry_list(
            spill_entries, raw_hdrs.raw_buf[..], spill_raw, pseudo, st_idx,
            out_buf, has_host, has_cookie, cookie_sensitive,
        );
        guard err2 == rfc::H3_ERR_NO_ERROR else { return err2; }
    }
    if has_cookie {
        guard append_h3_hdr_buf_entry(
            out_buf,
            "cookie",
            g_h3_edge_cookie_scratch[..],
            cookie_sensitive,
        ) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_request_headers(
    slot:          const H3EdgeSlot&,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    st_idx:        i64,
    out_buf:       H3EdgeHdrBuf&,
) -> u64 {
    guard validate_h3_request_pseudo(slot, pseudo) else {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    guard append_pseudo_headers_to_buf(pseudo, out_buf) else {
        return rfc::H3_ERR_EXCESSIVE_LOAD;
    }
    var has_host = false;
    let entry_err = build_edge_request_entries(
        raw_hdrs,
        spill_entries,
        spill_raw,
        pseudo,
        st_idx,
        out_buf,
        has_host,
    );
    if entry_err != rfc::H3_ERR_NO_ERROR {
        return entry_err;
    }
    let method = pseudo.method[..];
    let scheme = pseudo.scheme[..];
    let needs_auth = scheme.eq_ascii_fold("http") || scheme.eq_ascii_fold("https");
    if !pseudo.has_authority && !has_host && method != "CONNECT" && needs_auth {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_trailer_list(
    entries:   const http::HeaderEntry[:],
    raw_buf:   const u8[:],
    spill_raw: const u8[:],
    out_buf:   H3EdgeHdrBuf&,
) -> u64 {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw_buf, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw_buf, spill_raw, ent);
        guard is_valid_edge_field_common(name, val) else {
            return rfc::H3_ERR_MESSAGE_ERROR;
        }
        guard append_h3_hdr_buf_entry(out_buf, name, val, http::is_sensitive(ent)) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        };
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_and_build_edge_trailers(
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_buf:       H3EdgeHdrBuf&,
) -> u64 {
    if pseudo.has_method || pseudo.has_scheme || pseudo.has_authority
        || pseudo.has_path || pseudo.has_protocol || pseudo.has_status
    {
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    let err1 = validate_and_build_edge_trailer_list(
        raw_hdrs.entries[..], raw_hdrs.raw_buf[..], spill_raw, out_buf,
    );
    guard err1 == rfc::H3_ERR_NO_ERROR else { return err1; }
    if spill_entries.len > 0 {
        return validate_and_build_edge_trailer_list(
            spill_entries, raw_hdrs.raw_buf[..], spill_raw, out_buf,
        );
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn enqueue_edge_headers_event(
    slot_idx: i64,
    st_idx:   i64,
    h_idx:    i64,
    role:     H3EdgeSectionRole,
    end_now:  bool,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if role == H3EdgeSectionRole.Request {
        guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestHead, st.stream_id, h_idx, -1, end_now, 0) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        st.msg_phase = H3EdgeMsgPhase.ReadingBody;
        if end_now { st.finished = true; }
        return true;
    }
    st.msg_phase = H3EdgeMsgPhase.ExpectEofAfterTrailers;
    if !end_now {
        st.deferred_trailers_idx = h_idx;
        return true;
    }
    guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestEnd, st.stream_id, h_idx, -1, true, 0) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    st.finished = true;
    return true;
}

fn deliver_edge_headers_section(
    slot_idx:      i64,
    st_idx:        i64,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    role:          H3EdgeSectionRole,
    at_msg_end:    H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    let h_idx = alloc_h3_hdr_buf();
    guard h_idx >= 0 && h_idx < g_h3_edge_hdr_bufs.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let build_err = if role == H3EdgeSectionRole.Request {
        validate_and_build_edge_request_headers(
            slot, pseudo, raw_hdrs, spill_entries, spill_raw, st_idx, g_h3_edge_hdr_bufs[h_idx].value,
        )
    } else {
        validate_and_build_edge_trailers(
            pseudo, raw_hdrs, spill_entries, spill_raw, g_h3_edge_hdr_bufs[h_idx].value,
        )
    };
    if build_err != rfc::H3_ERR_NO_ERROR {
        free_h3_hdr_buf(h_idx);
        return emit_h3_stream_reset(slot_idx, st_idx, build_err);
    }
    if role == H3EdgeSectionRole.Request && pseudo.method[..] == "CONNECT" {
        st.is_connect = true;
    }
    let end_now = at_msg_end == H3EdgeEndFlag.Fin;
    // RFC 9114 Section 4.1: HTTP Message Framing - Verify Content-Length at message completion or trailers.
    let cl_bad = if role == H3EdgeSectionRole.Request {
        end_now && st.has_content_length && st.expected_content_length != 0
    } else {
        st.has_content_length && st.body_bytes_received != st.expected_content_length
    };
    if cl_bad {
        free_h3_hdr_buf(h_idx);
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    return enqueue_edge_headers_event(slot_idx, st_idx, h_idx, role, end_now);
}

fn finish_decoded_h3_headers_section(
    slot_idx:      i64,
    st_idx:        i64,
    section:       const u8[:],
    qerr:          QpackError,
    pseudo:        const PseudoHeaders&,
    raw_hdrs:      const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    role:          H3EdgeSectionRole,
    at_msg_end:    H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    if qerr == QpackError.StreamBlocked {
        return true, true;
    }
    if qerr == QpackError.MessageError {
        return false, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    if qerr == QpackError.HeaderListTooLarge {
        return false, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    if qerr != QpackError.None {
        return false, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_QPACK_DECOMPRESSION_FAILED);
    }
    let ric, r_err = decode_qpack_section_ric(slot.qpack_dec_table, section);
    if r_err == QpackError.None && ric > 0 {
        let ub_idx = ensure_h3_uni_bufs(slot);
        let enc_ok = ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len &&
            encode_qpack_section_ack(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, st.stream_id);
        if enc_ok {
            if ric > slot.qpack_dec_acked_count {
                slot.qpack_dec_acked_count = ric;
            }
        } else {
            guard slot.pending_qpack_acks.try_push(st.stream_id) &&
                  slot.pending_qpack_ack_rics.try_push(ric) else {
                return false, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
        }
    }
    return false, deliver_edge_headers_section(
        slot_idx, st_idx, pseudo, raw_hdrs, spill_entries, spill_raw, role, at_msg_end,
    );
}

// Decodes an oversized (>4 KiB or >8 KiB expanded) QPACK field section using a 64 KiB
// `http::OverflowArena` spill buffer and delivers request or trailer headers.
//
// Example:
//   section = [0x00, 0x00, ... (>8 KiB)], role = Request, at_msg_end = Fin
//   returns: blocked = false, ok = true (spills oversized entries into H3EdgeHdrBuf)
fn decode_and_deliver_headers_section_spill(
    slot_idx:   i64,
    st_idx:     i64,
    section:    const u8[:],
    role:       H3EdgeSectionRole,
    at_msg_end: H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    var pseudo = PseudoHeaders { is_trailer: role == H3EdgeSectionRole.Trailers, .. };
    var raw_hdrs = http::HeaderMap { .. };
    var raw_arena = http::OverflowArena { .. };
    defer {
        http::reset_overflow_arena(raw_arena);
        zero_clear(raw_hdrs.raw_buf);
    };
    let qerr = decode_or_track_blocked_qpack_to_map_spill(
        slot.qpack_dec_table,
        st.stream_id,
        section,
        pseudo,
        raw_hdrs,
        raw_arena,
        slot.local_settings.max_field_section_size,
    );
    return finish_decoded_h3_headers_section(
        slot_idx, st_idx, section, qerr, pseudo, raw_hdrs,
        raw_arena.spill_entries[..], raw_arena.spill_raw[..], role, at_msg_end,
    );
}

// Decodes a QPACK field section into `out_ev` request or trailer headers, blocking if dynamic
// table entries have not yet arrived (RFC 9114 Section 4.1.2, RFC 9204 Section 2.2.1).
//
// Example:
//   section = [0x00, 0x00, 0xD1, ...], role = Request, at_msg_end = Fin
//   returns: blocked = false, ok = true (queues RequestHead with end_stream = true)
fn decode_and_deliver_headers_section(
    slot_idx:   i64,
    st_idx:     i64,
    section:    const u8[:],
    role:       H3EdgeSectionRole,
    at_msg_end: H3EdgeEndFlag,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false, false;
    }
    if section.len > 4096 {
        return decode_and_deliver_headers_section_spill(slot_idx, st_idx, section, role, at_msg_end);
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    h3_internal::clear_h3_pseudo_headers(g_h3_edge_dec_pseudo, false);
    g_h3_edge_dec_pseudo.is_trailer = role == H3EdgeSectionRole.Trailers;
    g_h3_edge_dec_map.clear();
    g_h3_edge_dec_val.clear();
    defer {
        zero_clear(g_h3_edge_dec_map.raw_buf);
        g_h3_edge_dec_map.clear();
        zero_clear(g_h3_edge_dec_val);
        h3_internal::clear_h3_pseudo_headers(g_h3_edge_dec_pseudo, false);
    };
    let qerr = decode_or_track_blocked_qpack_to_map_with_scratch(
        slot.qpack_dec_table,
        st.stream_id,
        section,
        g_h3_edge_dec_pseudo,
        g_h3_edge_dec_map,
        g_h3_edge_dec_val,
        slot.local_settings.max_field_section_size,
    );
    if (qerr == QpackError.HeaderListTooLarge || qerr == QpackError.DecompressionFailed) &&
       slot.local_settings.max_field_section_size > 8192 {
        return decode_and_deliver_headers_section_spill(slot_idx, st_idx, section, role, at_msg_end);
    }
    return finish_decoded_h3_headers_section(
        slot_idx, st_idx, section, qerr, g_h3_edge_dec_pseudo, g_h3_edge_dec_map,
        g_h3_edge_dec_map.entries[..0], "", role, at_msg_end,
    );
}

fn push_blocked_chunk(st_idx: i64, chunk: const u8[:]) -> bool {
    let c_idx = alloc_h3_chunk();
    guard c_idx >= 0 && c_idx < g_h3_edge_chunks.len else { return false; }
    guard g_h3_edge_chunks[c_idx].value.buf.try_append(chunk) else {
        free_h3_chunk(c_idx);
        return false;
    };
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        free_h3_chunk(c_idx);
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    st.blocked_bytes += chunk.len as u64;
    let prev_tail = st.blocked_tail;
    if prev_tail >= 0 && prev_tail < g_h3_edge_chunks.len {
        g_h3_edge_chunks[prev_tail].value.next_chunk = c_idx;
    } else {
        st.blocked_head = c_idx;
    }
    st.blocked_tail = c_idx;
    return true;
}

fn fill_blocked_tail_chunk(st_idx: i64, tail: const u8[:]) -> i64, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return 0, false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let bt = st.blocked_tail;
    guard bt >= 0 && bt < g_h3_edge_chunks.len && tail.len > 0 else { return 0, true; }
    let tail_ch .= g_h3_edge_chunks[bt].value;
    let take = min(max(tail_ch.buf.cap - tail_ch.buf.len, 0), tail.len);
    guard take > 0 else { return 0, true; }
    guard take <= tail.len && tail_ch.buf.try_append(tail[..take]) else { return 0, false; }
    st.blocked_bytes += take as u64;
    return take, true;
}

fn push_blocked_chunk_step(st_idx: i64, tail: const u8[:], off: i64&) -> bool {
    let cur = off;
    guard cur >= 0 && cur < tail.len else { return false; }
    let take = min((H3_EDGE_DATA_CHUNK_CAP as i64), tail.len - cur);
    let end_i = cur + take;
    guard take > 0 && end_i >= cur && end_i <= tail.len else { return false; }
    guard push_blocked_chunk(st_idx, tail[cur..end_i]) else { return false; }
    off = end_i;
    return true;
}

fn queue_stream_blocked_tail(st_idx: i64, tail: const u8[:], end_flag: H3EdgeEndFlag) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    guard goose_core::add_sat_u64(st.blocked_bytes, tail.len as u64) <= H3_EDGE_MAX_BLOCKED_BYTES_PER_STREAM else {
        return false;
    }
    var off, ok_tail = fill_blocked_tail_chunk(st_idx, tail);
    guard ok_tail else { return false; }
    for _ in tail.len {
        if off >= tail.len { break; }
        guard push_blocked_chunk_step(st_idx, tail, off) else { return false; }
    }
    if end_flag == H3EdgeEndFlag.Fin {
        st.blocked_has_fin = true;
    }
    return true;
}

fn ensure_stream_hdr_accum(slot_idx: i64, st_idx: i64) -> i64 {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return -1; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.hdr_accum_idx < 0 {
        st.hdr_accum_idx = alloc_h3_hdr_accum();
    }
    let acc_i = st.hdr_accum_idx;
    if acc_i < 0 || acc_i >= g_h3_edge_hdr_accums.len {
        let _ = emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        return -1;
    }
    return acc_i;
}

fn enter_stream_blocked(
    slot_idx: i64,
    st_idx:   i64,
    section:  const u8[:],
    role:     H3EdgeSectionRole,
    tail:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.hdr_accum_idx < 0 {
        let acc_i = ensure_stream_hdr_accum(slot_idx, st_idx);
        guard acc_i >= 0 && acc_i < g_h3_edge_hdr_accums.len else { return false; }
        guard g_h3_edge_hdr_accums[acc_i].value.buf.try_append(section) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        };
    }
    st.blocked_on_qpack = true;
    st.blocked_is_trailers = role == H3EdgeSectionRole.Trailers;
    guard queue_stream_blocked_tail(st_idx, tail, end_flag) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    return true;
}

fn begin_bidi_headers_accum(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    avail:       u64,
    rem_data:    const u8[:],
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let acc_i = ensure_stream_hdr_accum(slot_idx, st_idx);
    guard acc_i >= 0 && acc_i < g_h3_edge_hdr_accums.len else { return false; }
    let accum .= g_h3_edge_hdr_accums[acc_i].value;
    accum.buf.clear();
    guard accum.buf.try_append(rem_data) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    st.frame_remaining = goose_core::sub_sat_u64(payload_len, avail);
    st.stage = H3EdgeBidiStage.ReadHeadersPayload;
    return true;
}

fn deliver_bidi_headers_payload(
    slot_idx:    i64,
    st_idx:      i64,
    rem:         const u8[:],
    payload_len: u64,
    role:        H3EdgeSectionRole,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    let plen_i = payload_len as i64;
    guard plen_i >= 0 && plen_i <= rem.len else { return false; }
    let section = rem[..plen_i];
    let tail = rem[plen_i..];
    let at_end = if end_flag == H3EdgeEndFlag.Fin && tail.len == 0 {
        H3EdgeEndFlag.Fin
    } else {
        H3EdgeEndFlag.Open
    };
    let blocked, ok = decode_and_deliver_headers_section(slot_idx, st_idx, section, role, at_end);
    if !ok {
        return false;
    }
    if blocked {
        return enter_stream_blocked(slot_idx, st_idx, section, role, tail, end_flag);
    }
    return true;
}

// Starts decoding a bidi HEADERS section or begins accumulating split payload bytes.
// Advances `pos` past any consumed payload bytes.
//
// Example:
//   payload_len = 4, data = "\x00\x00\xD1\xD7", pos = 0
//   returns: ok = true, pos = 4 (delivers RequestHead)
fn start_bidi_headers_frame(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    data:        const u8[:],
    pos:         i64&,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers ||
       st.connect_tunnel_open {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if payload_len > H3_EDGE_HDR_SECTION_CAP {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let role = if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        H3EdgeSectionRole.Request
    } else {
        H3EdgeSectionRole.Trailers
    };
    let cur = pos;
    guard cur >= 0 && cur <= data.len else { return false; }
    let rem = data[cur..];
    if (rem.len as u64) < payload_len {
        guard begin_bidi_headers_accum(slot_idx, st_idx, payload_len, rem.len as u64, rem) else {
            return false;
        }
        pos = data.len;
        return true;
    }
    pos = goose_core::add_sat_i64(cur, payload_len as i64);
    return deliver_bidi_headers_payload(slot_idx, st_idx, rem, payload_len, role, end_flag);
}

fn start_bidi_data_frame(
    slot_idx:    i64,
    st_idx:      i64,
    payload_len: u64,
    rem_avail:   u64,
    end_flag:    H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.msg_phase != H3EdgeMsgPhase.ReadingBody {
        // RFC 9114 Section 4.1: HTTP Message Framing - DATA requires prior HEADERS and precedes trailers.
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    let is_final_frame = end_flag == H3EdgeEndFlag.Fin && payload_len >= rem_avail;
    if !check_h3_tiny_data_budget(g_h3_edge_slots[slot_idx].value, payload_len, is_final_frame) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    st.frame_remaining = payload_len;
    st.stage = if payload_len > 0 { H3EdgeBidiStage.ReadDataPayload } else { H3EdgeBidiStage.ReadHeader };
    return true;
}

// Parses one HTTP/3 bidi frame header from buffered/new bytes and updates stream stage.
// Advances `pos` past consumed header bytes.
//
// Example:
//   data = "\x00\x05hello", pos = 0
//   returns: ok = true, stage = ReadDataPayload, frame_remaining = 5
fn parse_bidi_frame_header_step(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    var hdr = FrameHeader { .. };
    let rstate = read_varint_frame_hdr_step(st.hdr_buf, data, pos, hdr);
    if rstate == H3HdrReadState.Error {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if rstate == H3HdrReadState.NeedMore {
        return true;
    }
    if hdr.frame_type == rfc::H3_FRAME_PUSH_PROMISE || !rfc::is_allowed_on_request_stream(hdr.frame_type) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if !update_h3_empty_streak(st.empty_streak, hdr.payload_len) {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    if hdr.frame_type == rfc::H3_FRAME_DATA {
        let rem_avail = goose_core::sub_sat_i64(data.len, pos) as u64;
        return start_bidi_data_frame(slot_idx, st_idx, hdr.payload_len, rem_avail, end_flag);
    }
    if hdr.frame_type == rfc::H3_FRAME_HEADERS {
        return start_bidi_headers_frame(slot_idx, st_idx, hdr.payload_len, data, pos, end_flag);
    }
    st.frame_remaining = hdr.payload_len;
    st.stage = if hdr.payload_len > 0 { H3EdgeBidiStage.SkipUnknownPayload } else { H3EdgeBidiStage.ReadHeader };
    return true;
}

inline fn track_h3_body_bytes(st: H3EdgeStreamSlot&, take: i64) -> bool {
    guard take >= 0 else { return true; }
    let add_u = take as u64;
    if st.has_content_length {
        if st.body_bytes_received > st.expected_content_length
            || add_u > st.expected_content_length - st.body_bytes_received
        {
            return false;
        }
    }
    st.body_bytes_received += add_u;
    return true;
}

fn coalesce_h3_tail_data_chunk(slot_idx: i64, st_idx: i64, chunk: const u8[:]) -> i64, bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return 0, false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let tail_ev_idx = slot.ev_fifo.tail as i64;
    guard tail_ev_idx >= 0 && tail_ev_idx < g_h3_edge_events.len && chunk.len > 0 else { return 0, true; }
    let tail_ev .= g_h3_edge_events[tail_ev_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    let ch_idx = tail_ev.chunk_idx;
    guard tail_ev.kind == H3EdgeEventKind.RequestData
        && tail_ev.stream_id == st.stream_id
        && ch_idx >= 0
        && ch_idx < g_h3_edge_chunks.len else {
        return 0, true;
    }
    let tail_ch .= g_h3_edge_chunks[ch_idx].value;
    let free_space = tail_ch.buf.cap - tail_ch.buf.len;
    guard free_space > 0 else { return 0, true; }
    let take = min(free_space, chunk.len);
    guard take >= 0 && take <= chunk.len && track_h3_body_bytes(st, take) else {
        return -1, emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    guard tail_ch.buf.try_append(chunk[..take]) else {
        return 0, emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    };
    return take, true;
}

fn emit_single_data_chunk(slot_idx: i64, st_idx: i64, chunk: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    guard track_h3_body_bytes(st, chunk.len) else {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    guard slot.queued_data_chunks < H3_EDGE_MAX_QUEUED_CHUNKS_PER_SESSION else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    let c_idx = alloc_h3_chunk();
    guard c_idx >= 0 && c_idx < g_h3_edge_chunks.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    guard g_h3_edge_chunks[c_idx].value.buf.try_append(chunk) else {
        free_h3_chunk(c_idx);
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    };
    guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestData, st.stream_id, -1, c_idx, false, 0) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return true;
}

fn step_data_payload_chunk(slot_idx: i64, st_idx: i64, payload: const u8[:], off: i64&) -> bool, bool {
    let cur = off;
    guard cur >= 0 && cur < payload.len else { return true, false; }
    let coalesced, ok_coal = coalesce_h3_tail_data_chunk(slot_idx, st_idx, payload[cur..]);
    guard ok_coal else { return true, false; }
    if coalesced < 0 { return true, true; }
    if coalesced > 0 {
        guard coalesced <= payload.len - cur else { return true, false; }
        off = cur + coalesced;
        return false, true;
    }
    let take = min((H3_EDGE_DATA_CHUNK_CAP as i64), payload.len - cur);
    let end_i = cur + take;
    guard take > 0 && end_i >= cur && end_i <= payload.len else { return true, false; }
    guard emit_single_data_chunk(slot_idx, st_idx, payload[cur..end_i]) else { return true, false; }
    off = end_i;
    return false, true;
}

fn stream_data_payload_chunks(slot_idx: i64, st_idx: i64, payload: const u8[:]) -> bool {
    var off: i64 = 0;
    for _ in payload.len {
        if off >= payload.len { break; }
        let stop, ok = step_data_payload_chunk(slot_idx, st_idx, payload, off);
        if stop { return ok; }
    }
    return true;
}

fn emit_bidi_fin_request_end(slot_idx: i64, st_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    var tr_idx: i64 = -1;
    if st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers {
        tr_idx = st.deferred_trailers_idx;
        st.deferred_trailers_idx = -1;
    }
    if st.msg_phase == H3EdgeMsgPhase.ReadingBody || st.msg_phase == H3EdgeMsgPhase.ExpectEofAfterTrailers {
        guard enqueue_h3_event(slot_idx, H3EdgeEventKind.RequestEnd, st.stream_id, tr_idx, -1, true, 0) else {
            return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
    }
    st.finished = true;
    return true;
}

fn handle_bidi_fin(slot_idx: i64, st_idx: i64) -> bool {
    guard slot_idx >= 0 && slot_idx < g_h3_edge_slots.len && st_idx >= 0 && st_idx < g_h3_edge_streams.len else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let st .= g_h3_edge_streams[st_idx].value;
    if st.errored { return true; }
    if st.blocked_on_qpack {
        st.blocked_has_fin = true;
        return true;
    }
    if st.hdr_buf.len > 0 || st.stage != H3EdgeBidiStage.ReadHeader {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_ERROR);
    }
    if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        if !st.finished {
            return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_REQUEST_INCOMPLETE);
        }
        return !slot.conn_failed;
    }
    if st.has_content_length && st.body_bytes_received != st.expected_content_length {
        return emit_h3_stream_reset(slot_idx, st_idx, rfc::H3_ERR_MESSAGE_ERROR);
    }
    if !st.finished {
        return emit_bidi_fin_request_end(slot_idx, st_idx);
    }
    return true;
}

fn finish_bidi_headers_payload(
    slot_idx:  i64,
    st_idx:    i64,
    accum_idx: i64,
    next_pos:  i64,
    data:      const u8[:],
    end_flag:  H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len &&
          accum_idx >= 0 && accum_idx < g_h3_edge_hdr_accums.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let role = if st.msg_phase == H3EdgeMsgPhase.ExpectHeaders {
        H3EdgeSectionRole.Request
    } else {
        H3EdgeSectionRole.Trailers
    };
    let at_end = if end_flag == H3EdgeEndFlag.Fin && next_pos == data.len {
        H3EdgeEndFlag.Fin
    } else {
        H3EdgeEndFlag.Open
    };
    let acc_buf .= g_h3_edge_hdr_accums[accum_idx].value.buf;
    let alen = acc_buf.len;
    guard alen >= 0 && alen <= acc_buf.cap else { return false; }
    let blocked, ok = decode_and_deliver_headers_section(slot_idx, st_idx, acc_buf[..alen], role, at_end);
    if !ok {
        free_h3_hdr_accum(accum_idx);
        st.hdr_accum_idx = -1;
        return false;
    }
    if blocked {
        guard next_pos >= 0 && next_pos <= data.len else { return false; }
        return enter_stream_blocked(slot_idx, st_idx, "", role, data[next_pos..], end_flag);
    }
    free_h3_hdr_accum(accum_idx);
    st.hdr_accum_idx = -1;
    return true;
}

// Appends split HEADERS payload bytes up to `frame_remaining` and decodes on completion.
// Advances `pos` past all consumed payload bytes.
//
// Example:
//   data = "rest_of_qpack...", pos = 0, frame_remaining = 14
//   returns: ok = true, pos = 14, frame_remaining = 0
fn step_bidi_headers_payload(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    let cur = pos;
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && cur >= 0 && cur <= data.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let accum_idx = st.hdr_accum_idx;
    guard accum_idx >= 0 && accum_idx < g_h3_edge_hdr_accums.len else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_INTERNAL);
    }
    let avail = (data.len - cur) as u64;
    let take = min(st.frame_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= data.len &&
          g_h3_edge_hdr_accums[accum_idx].value.buf.try_append(data[cur..next_pos]) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    pos = next_pos;
    st.frame_remaining = goose_core::sub_sat_u64(st.frame_remaining, take as u64);
    if st.frame_remaining > 0 {
        return true;
    }
    st.stage = H3EdgeBidiStage.ReadHeader;
    return finish_bidi_headers_payload(slot_idx, st_idx, accum_idx, next_pos, data, end_flag);
}

// Consumes one chunk of DATA payload or unknown-frame bytes on a bidi stream.
// Advances `pos` past consumed bytes.
//
// Example:
//   stage = ReadDataPayload, frame_remaining = 5, data = "hello"
//   returns: ok = true, pos = 5, stage = ReadHeader
fn step_bidi_body_or_skip(slot_idx: i64, st_idx: i64, data: const u8[:], pos: i64&) -> bool {
    let cur = pos;
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && cur >= 0 && cur <= data.len else {
        return false;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    let avail = (data.len - cur) as u64;
    let take = min(st.frame_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= data.len else { return false; }
    if st.stage == H3EdgeBidiStage.ReadDataPayload {
        guard stream_data_payload_chunks(slot_idx, st_idx, data[cur..next_pos]) else {
            return false;
        };
    }
    pos = next_pos;
    st.frame_remaining = goose_core::sub_sat_u64(st.frame_remaining, take as u64);
    if st.frame_remaining == 0 {
        st.stage = H3EdgeBidiStage.ReadHeader;
    }
    return true;
}

fn feed_blocked_bidi_bytes(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.blocked_has_fin && data.len > 0 {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    guard queue_stream_blocked_tail(st_idx, data, end_flag) else {
        return emit_h3_protocol_error(slot_idx, st.stream_id, rfc::H3_ERR_EXCESSIVE_LOAD);
    };
    return true;
}

// Dispatches one step of the bidirectional stream parser based on `st.stage`.
// Advances `pos` past any consumed frame bytes.
//
// Example:
//   stage = ReadHeader, data = "\x00\x05hello", pos = 0
//   returns: ok = true, pos = 2, stage = ReadDataPayload
fn dispatch_bidi_frame_step(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    pos:      i64&,
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.stage == H3EdgeBidiStage.ReadHeader {
        return parse_bidi_frame_header_step(slot_idx, st_idx, data, pos, end_flag);
    }
    if st.stage == H3EdgeBidiStage.ReadHeadersPayload {
        return step_bidi_headers_payload(slot_idx, st_idx, data, pos, end_flag);
    }
    return step_bidi_body_or_skip(slot_idx, st_idx, data, pos);
}

fn feed_bidi_stream_bytes(
    slot_idx: i64,
    st_idx:   i64,
    data:     const u8[:],
    end_flag: H3EdgeEndFlag,
) -> bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.blocked_on_qpack {
        return feed_blocked_bidi_bytes(slot_idx, st_idx, data, end_flag);
    }
    var pos: i64 = 0;
    for _ in data.len {
        if pos >= data.len || st.errored || st.blocked_on_qpack { break; }
        guard dispatch_bidi_frame_step(slot_idx, st_idx, data, pos, end_flag) else { return false; };
    }
    if end_flag == H3EdgeEndFlag.Fin && !st.blocked_on_qpack {
        return handle_bidi_fin(slot_idx, st_idx);
    }
    return true;
}

fn find_chunk_chain_tail(chain_head: i64) -> i64 {
    var tail = chain_head;
    for _ in g_h3_edge_chunks.len {
        guard tail >= 0 && tail < g_h3_edge_chunks.len else { break; }
        let nxt = g_h3_edge_chunks[tail].value.next_chunk;
        if nxt < 0 { break; }
        tail = nxt;
    }
    return tail;
}

fn attach_blocked_chunk_chain(st_idx: i64, chain_head: i64, saved_fin: bool) {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return; }
    let st .= g_h3_edge_streams[st_idx].value;
    if chain_head >= 0 {
        let bt = st.blocked_tail;
        if bt < 0 || bt >= g_h3_edge_chunks.len {
            st.blocked_head = chain_head;
        } else {
            g_h3_edge_chunks[bt].value.next_chunk = chain_head;
        }
        st.blocked_tail = find_chunk_chain_tail(chain_head);
    }
    st.blocked_has_fin = saved_fin;
}

fn replay_blocked_header_section(
    slot_idx:  i64,
    st_idx:    i64,
    ch:        i64,
    saved_fin: bool,
) -> bool, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return false, false; }
    let st .= g_h3_edge_streams[st_idx].value;
    let h_idx = st.hdr_accum_idx;
    if h_idx < 0 || h_idx >= g_h3_edge_hdr_accums.len {
        return false, true;
    }
    let role = if st.blocked_is_trailers { H3EdgeSectionRole.Trailers } else { H3EdgeSectionRole.Request };
    let at_end = if ch < 0 && saved_fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    let acc_buf .= g_h3_edge_hdr_accums[h_idx].value.buf;
    let alen = acc_buf.len;
    guard alen >= 0 && alen <= acc_buf.cap else { return false, false; }
    let still_blocked, ok = decode_and_deliver_headers_section(
        slot_idx,
        st_idx,
        acc_buf[..alen],
        role,
        at_end,
    );
    if !ok {
        free_h3_hdr_accum(h_idx);
        st.hdr_accum_idx = -1;
        free_h3_chunk_chain(ch);
        return false, false;
    }
    if still_blocked {
        st.blocked_on_qpack = true;
        attach_blocked_chunk_chain(st_idx, ch, saved_fin);
        return true, true;
    }
    free_h3_hdr_accum(h_idx);
    st.hdr_accum_idx = -1;
    return false, true;
}

fn replay_blocked_chunk_step(slot_idx: i64, st_idx: i64, ch: i64, saved_fin: bool) -> i64, bool, bool {
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len && ch >= 0 && ch < g_h3_edge_chunks.len else {
        return -1, true, true;
    }
    let ch_slot .= g_h3_edge_chunks[ch].value;
    g_h3_edge_replay_scratch.clear();
    let _ = g_h3_edge_replay_scratch.try_append(ch_slot.buf[..]);
    let next_ch = ch_slot.next_chunk;
    free_h3_chunk(ch);
    let chunk_end = if next_ch < 0 && saved_fin { H3EdgeEndFlag.Fin } else { H3EdgeEndFlag.Open };
    guard feed_bidi_stream_bytes(slot_idx, st_idx, g_h3_edge_replay_scratch[..], chunk_end) else {
        free_h3_chunk_chain(next_ch);
        return -1, true, false;
    };
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return -1, true, false; }
    if g_h3_edge_streams[st_idx].value.blocked_on_qpack {
        attach_blocked_chunk_chain(st_idx, next_ch, saved_fin);
        return -1, true, true;
    }
    return next_ch, false, true;
}

fn replay_unblocked_stream(slot_idx: i64, blocked_stream_id: u64) -> bool {
    let st_idx = find_h3_stream(slot_idx, blocked_stream_id);
    if st_idx < 0 || st_idx >= g_h3_edge_streams.len {
        return true;
    }
    let st .= g_h3_edge_streams[st_idx].value;
    if !st.blocked_on_qpack || st.errored {
        return true;
    }
    st.blocked_on_qpack = false;
    var ch = st.blocked_head;
    let saved_fin = st.blocked_has_fin;
    st.blocked_head = -1;
    st.blocked_tail = -1;
    st.blocked_bytes = 0;
    st.blocked_has_fin = false;

    let still_blocked, hdr_ok = replay_blocked_header_section(slot_idx, st_idx, ch, saved_fin);
    if !hdr_ok || still_blocked {
        return hdr_ok;
    }
    for _ in g_h3_edge_chunks.len {
        let next_ch, stop, ok = replay_blocked_chunk_step(slot_idx, st_idx, ch, saved_fin);
        if stop { return ok; }
        ch = next_ch;
    }
    return true;
}

// Identifies which QPACK unidirectional instruction stream `step_qpack_stream_instr` and
// `drain_qpack_stream_buf` are draining (RFC 9204 Sections 4.3 and 4.4).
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

inline fn max_h3_resp_section_size(slot: const H3EdgeSlot&) -> u64 {
    return if slot.peer_settings_received {
        slot.peer_settings.max_field_section_size
    } else {
        http::MAX_OVERFLOW_RAW_BYTES as u64
    };
}

// Per-header QPACK encoding mode used by `encode_edge_resp_header_entry` when serializing
// outbound HTTP/3 response headers in `http3/server_session.goose`. Defaults to `AllowDynamic`.
enum H3EdgeRespIndexMode {
    // Static table lookup or literal encoding only (no dynamic table insertion).
    StaticOnly,
    // Permit dynamic table lookup/insertion when `qpack_enc_table.capacity_bytes > 0`.
    AllowDynamic,
    // Sensitive header: emit literal with never-indexed N-bit set and Huffman disabled.
    NeverIndex,
}

fn encode_edge_resp_header_entry(
    slot:               H3EdgeSlot&,
    stream_id:          u64,
    base:               u64,
    name:               const u8[:],
    val:                const u8[:],
    field_section_size: u64&,
    out_qpack:          u8[>..]&,
    max_dyn_abs:        u64&,
    used_any_dyn:       bool&,
    mode:               H3EdgeRespIndexMode = H3EdgeRespIndexMode.AllowDynamic,
) -> bool {
    if name.len == 0 || name.len > 256 || name[0] == ':' {
        return false;
    }
    var lower_name: u8[..256] = [];
    name.to_lower_ascii(lower_name);
    if !validate_qpack_field_name(lower_name[..]) || !validate_qpack_field_val(val) {
        return false;
    }
    if lower_name[..] == "te" || h3_internal::is_forbidden_connection_header(lower_name[..], val) {
        return false;
    }
    let name_val_len = goose_core::add_sat_u64(lower_name.len as u64, val.len as u64);
    let line_cost = goose_core::add_sat_u64(name_val_len, H3_EDGE_FIELD_OVERHEAD);
    field_section_size = goose_core::add_sat_u64(field_section_size, line_cost);
    if field_section_size > max_h3_resp_section_size(slot) {
        return false;
    }
    if mode == H3EdgeRespIndexMode.NeverIndex {
        guard encode_qpack_field(out_qpack, lower_name[..], val, false, QpackIndexingPolicy.NeverIndex) else {
            return false;
        }
    } else if mode == H3EdgeRespIndexMode.AllowDynamic && slot.qpack_enc_table.capacity_bytes > 0 {
        let ub_idx = ensure_h3_uni_bufs(slot);
        guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
        guard encode_qpack_field_dynamic(
            slot.qpack_enc_table, stream_id, base, lower_name[..], val,
            out_qpack, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf, max_dyn_abs, used_any_dyn, true,
        ) else { return false; }
    } else {
        guard encode_qpack_field(out_qpack, lower_name[..], val, true, QpackIndexingPolicy.Default) else {
            return false;
        }
    }
    return out_qpack.len <= http::MAX_OVERFLOW_RAW_BYTES;
}

fn encode_edge_resp_entries<B>(
    slot:               H3EdgeSlot&,
    stream_id:          u64,
    base:               u64,
    entries:            const http::HeaderEntry[:],
    raw:                const u8[:],
    spill_raw:          const u8[:],
    field_section_size: u64&,
    out_qpack:          B&,
    max_dyn_abs:        u64&,
    used_any_dyn:       bool&,
    allow_dynamic:      bool = true,
) -> bool {
    for &ent in entries {
        let name = http::resolve_entry_name_buf(raw, spill_raw, ent);
        let val = http::resolve_entry_value_buf(raw, spill_raw, ent);
        let mode = if http::is_sensitive(ent) {
            H3EdgeRespIndexMode.NeverIndex
        } else if allow_dynamic {
            H3EdgeRespIndexMode.AllowDynamic
        } else {
            H3EdgeRespIndexMode.StaticOnly
        };
        guard encode_edge_resp_header_entry(
            slot, stream_id, base, name, val, field_section_size, out_qpack,
            max_dyn_abs, used_any_dyn, mode,
        ) else { return false; };
    }
    return true;
}

// Defense(h3-connect-only-data): Marks the edge stream as a CONNECT tunnel after a 2xx response
// so later HEADERS frames fail H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
fn mark_edge_connect_tunnel_open(slot_idx: i64, stream_id: u64, status_code: i32) {
    guard status_code >= 200 && status_code < 300 else { return; }
    let st_idx = find_h3_stream(slot_idx, stream_id);
    guard st_idx >= 0 && st_idx < g_h3_edge_streams.len else { return; }
    let st .= g_h3_edge_streams[st_idx].value;
    if st.is_connect {
        st.connect_tunnel_open = true;
    }
}

fn h3_edge_encode_resp_headers_body(
    slot_idx:      i64,
    slot:          H3EdgeSlot&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      u8[>..]&,
    stream_id:     u64,
    use_dyn:       bool,
) -> bool {
    var status_buf: u8[..8] = [];
    (status_code as u32).format_u32_dec(status_buf);
    g_h3_resp_fields_scratch.clear();
    g_h3_resp_qpack_scratch.clear();
    defer {
        zero_clear(g_h3_resp_fields_scratch);
        zero_clear(g_h3_resp_qpack_scratch);
    };
    let base = slot.qpack_enc_table.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    if use_dyn {
        let ub_idx = ensure_h3_uni_bufs(slot);
        guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return false; }
        guard encode_qpack_field_dynamic(
            slot.qpack_enc_table, stream_id, base, ":status", status_buf[..],
            g_h3_resp_fields_scratch, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf,
            max_dyn_abs, used_any_dyn, true,
        ) else { return false; }
    } else {
        guard encode_qpack_field(g_h3_resp_fields_scratch, ":status", status_buf[..], true) else {
            return false;
        }
    }
    var field_section_size = goose_core::add_sat_u64(H3_EDGE_STATUS_FIELD_OVERHEAD, status_buf.len as u64);
    guard field_section_size <= max_h3_resp_section_size(slot) else { return false; };
    guard encode_edge_resp_entries(
        slot, stream_id, base, headers.entries[..], headers.raw_buf[..], spill_raw,
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, use_dyn,
    ) && encode_edge_resp_entries(
        slot, stream_id, base, spill_entries, headers.raw_buf[..], spill_raw,
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, use_dyn,
    ) else { return false; };
    guard prepend_qpack_section_prefix(
        slot.qpack_enc_table, stream_id, base, max_dyn_abs, used_any_dyn, g_h3_resp_qpack_scratch,
    ) && g_h3_resp_qpack_scratch.try_append(g_h3_resp_fields_scratch[..]) else {
        return false;
    }
    guard encode_headers_frame(out_wire, g_h3_resp_qpack_scratch[..]) else { return false; };
    mark_edge_connect_tunnel_open(slot_idx, stream_id, status_code);
    return true;
}

fn h3_edge_encode_resp_headers_dyn_snap(
    slot_idx:      i64,
    slot:          H3EdgeSlot&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      u8[>..]&,
    stream_id:     u64,
) -> bool {
    let saved_len = out_wire.len;
    let ub_pre = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    let saved_enc_len = if ub_pre >= 0 && ub_pre < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_pre].value.qenc_tx_buf.len
    } else {
        0
    };
    let saved_tbl = slot.qpack_enc_table;
    if h3_edge_encode_resp_headers_body(
        slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id, true,
    ) {
        return true;
    }
    out_wire.resize(saved_len);
    let ub_rb = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    if ub_rb >= 0 && ub_rb < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_rb].value.qenc_tx_buf.resize(saved_enc_len);
    }
    slot.qpack_enc_table = saved_tbl;
    return false;
}

fn h3_edge_encode_response_headers_slices(
    sess:          H3EdgeSession&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_wire:      u8[>..]&,
    stream_id:     u64  = 0,
    allow_dynamic: bool = true,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; };
    let slot .= g_h3_edge_slots[slot_idx].value;
    // RFC 9114 Section 4.3.2: Response Pseudo-Header Fields - Reject status outside 100..599 and forbid 101.
    if slot.conn_failed || status_code < H3_EDGE_STATUS_MIN || status_code > H3_EDGE_STATUS_MAX
        || status_code == rfc::STATUS_SWITCHING_PROTOCOLS
    {
        return false;
    }
    if allow_dynamic && slot.qpack_enc_table.capacity_bytes > 0 {
        return h3_edge_encode_resp_headers_dyn_snap(
            slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id,
        );
    }
    let saved_len = out_wire.len;
    if h3_edge_encode_resp_headers_body(
        slot_idx, slot, status_code, headers, spill_entries, spill_raw, out_wire, stream_id, false,
    ) {
        return true;
    }
    out_wire.resize(saved_len);
    return false;
}

// Encodes an HTTP/3 response HEADERS frame using static/literal QPACK (safe for any stream ID).
fn h3_edge_encode_response_headers(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[>..]&,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", out_wire, 0, false,
    );
}

// Encodes an HTTP/3 response HEADERS frame bound to explicit `stream_id` (allowing QPACK dynamic indexing).
fn h3_edge_encode_response_headers(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    out_wire:    u8[>..]&,
    stream_id:   u64,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, headers.entries[..0], "", out_wire, stream_id, true,
    );
}

// Encodes an HTTP/3 response HEADERS frame supporting up to 64 KiB `OverflowArena` headers (static/literal).
fn h3_edge_encode_response_headers_spill(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], out_wire, 0, false,
    );
}

// Encodes an HTTP/3 response HEADERS frame supporting up to 64 KiB `OverflowArena` headers on explicit `stream_id`.
fn h3_edge_encode_response_headers_spill(
    sess:        H3EdgeSession&,
    status_code: i32,
    headers:     const http::HeaderMap&,
    arena:       const http::OverflowArena&,
    out_wire:    u8[>..]&,
    stream_id:   u64,
) -> bool {
    return h3_edge_encode_response_headers_slices(
        sess, status_code, headers, arena.spill_entries[..], arena.spill_raw[..], out_wire, stream_id, true,
    );
}

inline fn maybe_activate_edge_qpack_enc(slot: H3EdgeSlot&) {
    guard slot.allow_dynamic_qpack_enc
        && slot.peer_settings_received
        && !slot.qpack_enc_activated
        && slot.peer_settings.qpack_max_table_capacity > 0 else {
        return;
    }
    let eff_cap = min(slot.peer_settings.qpack_max_table_capacity, slot.qpack_enc_table.max_capacity_bytes);
    guard eff_cap > 0 else { return; }
    let ub_idx = ensure_h3_uni_bufs(slot);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return; }
    if encode_qpack_set_capacity(
        slot.qpack_enc_table, eff_cap, g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf,
    ) {
        slot.qpack_enc_activated = true;
    }
}

// Configures local HTTP/3 settings (e.g., QPACK capacity, Extended CONNECT, H3 Datagram, WebTransport).
fn h3_edge_set_local_settings(sess: H3EdgeSession&, settings: const rfc::H3Settings&) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    guard settings.enable_connect_protocol <= 1
        && settings.h3_datagram <= 1
        && settings.enable_webtransport <= 1 else {
        return false;
    }
    let slot .= g_h3_edge_slots[slot_idx].value;
    slot.local_settings = settings;
    slot.qpack_dec_table.max_capacity_bytes = settings.qpack_max_table_capacity;
    slot.qpack_dec_table.max_blocked = min(settings.qpack_blocked_streams, 0xFFFFFFFF) as u32;
    slot.allow_dynamic_qpack_enc = settings.qpack_max_table_capacity > 0;
    maybe_activate_edge_qpack_enc(slot);
    return true;
}

// Encodes server HTTP/3 unidirectional stream preambles (`Control` + `SETTINGS`, `QPACK Encoder`, `QPACK Decoder`).
fn h3_edge_encode_uni_preambles(
    sess:     const H3EdgeSession&,
    out_ctrl: u8[>..]&,
    out_qenc: u8[>..]&,
    out_qdec: u8[>..]&,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    var c_buf: u8[..256] = [];
    var e_buf: u8[..16]  = [];
    var d_buf: u8[..16]  = [];
    guard encode_h3_preambles_with_settings(slot.local_settings, c_buf, e_buf, d_buf) else { return false; }
    out_ctrl.append(c_buf[..]);
    out_qenc.append(e_buf[..]);
    out_qdec.append(d_buf[..]);
    return true;
}

// Encodes an HTTP/3 response trailers HEADERS frame on `sess`, validating RFC 9114 §4.1 rules.
fn h3_edge_encode_response_trailers_impl(
    sess:          H3EdgeSession&,
    trailers:      const http::HeaderMap&,
    out_wire:      u8[>..]&,
    stream_id:     u64,
    allow_dynamic: bool,
) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    guard !slot.conn_failed else { return false; }
    for &ent in trailers.entries {
        let name = http::entry_name(trailers, ent);
        guard !name.eq_ascii_fold("content-length")
            && !name.eq_ascii_fold("host")
            && !name.eq_ascii_fold("trailer")
            && !rfc::is_connection_specific_header(name)
            && !rfc::is_disallowed_trailer_field(name) else {
            return false;
        }
    }
    let saved_len = out_wire.len;
    let ub_pre = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    let saved_enc_len = if ub_pre >= 0 && ub_pre < g_h3_edge_uni_bufs.len {
        g_h3_edge_uni_bufs[ub_pre].value.qenc_tx_buf.len
    } else {
        0
    };
    let saved_tbl = slot.qpack_enc_table;
    var committed = false;
    defer if !committed {
        out_wire.resize(saved_len);
        let ub_rb = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
        if ub_rb >= 0 && ub_rb < g_h3_edge_uni_bufs.len {
            g_h3_edge_uni_bufs[ub_rb].value.qenc_tx_buf.resize(saved_enc_len);
        }
        slot.qpack_enc_table = saved_tbl;
    };
    g_h3_resp_fields_scratch.clear();
    g_h3_resp_qpack_scratch.clear();
    defer {
        zero_clear(g_h3_resp_fields_scratch);
        zero_clear(g_h3_resp_qpack_scratch);
    };
    let base = slot.qpack_enc_table.insert_count;
    var max_dyn_abs = 0 as u64;
    var used_any_dyn = false;
    var field_section_size = 0 as u64;
    guard encode_edge_resp_entries(
        slot, stream_id, base, trailers.entries[..], trailers.raw_buf[..], "",
        field_section_size, g_h3_resp_fields_scratch, max_dyn_abs, used_any_dyn, allow_dynamic,
    ) else { return false; }
    guard prepend_qpack_section_prefix(
        slot.qpack_enc_table, stream_id, base, max_dyn_abs, used_any_dyn, g_h3_resp_qpack_scratch,
    ) && g_h3_resp_qpack_scratch.try_append(g_h3_resp_fields_scratch[..]) else {
        return false;
    }
    guard encode_headers_frame(out_wire, g_h3_resp_qpack_scratch[..]) else { return false; }
    committed = true;
    return true;
}

fn h3_edge_encode_response_trailers(
    sess:     H3EdgeSession&,
    trailers: const http::HeaderMap&,
    out_wire: u8[>..]&,
) -> bool {
    return h3_edge_encode_response_trailers_impl(sess, trailers, out_wire, 0, false);
}

fn h3_edge_encode_response_trailers(
    sess:      H3EdgeSession&,
    trailers:  const http::HeaderMap&,
    out_wire:  u8[>..]&,
    stream_id: u64,
) -> bool {
    return h3_edge_encode_response_trailers_impl(sess, trailers, out_wire, stream_id, true);
}

inline fn flush_pending_edge_qdec_tx(slot: H3EdgeSlot&) {
    guard slot.pending_qpack_cancels.len > 0 || slot.pending_qpack_acks.len > 0 else { return; }
    let ub_idx = ensure_h3_uni_bufs(slot);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return; }
    let qdec .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    while slot.pending_qpack_cancels.len > 0 {
        guard encode_qpack_stream_cancel(qdec, slot.pending_qpack_cancels[0]) else { break; }
        let n = slot.pending_qpack_cancels.len;
        for i in 1..n {
            let w = i - 1;
            guard w >= 0 && i < slot.pending_qpack_cancels.len else { break; }
            slot.pending_qpack_cancels[w] = slot.pending_qpack_cancels[i];
        }
        slot.pending_qpack_cancels.resize(n - 1);
    }
    while slot.pending_qpack_acks.len > 0 && slot.pending_qpack_ack_rics.len == slot.pending_qpack_acks.len {
        let sid = slot.pending_qpack_acks[0];
        let ric = slot.pending_qpack_ack_rics[0];
        guard encode_qpack_section_ack(qdec, sid) else { break; }
        if ric > slot.qpack_dec_acked_count {
            slot.qpack_dec_acked_count = ric;
        }
        let n = slot.pending_qpack_acks.len;
        for i in 1..n {
            let w = i - 1;
            guard w >= 0 && i < slot.pending_qpack_acks.len && i < slot.pending_qpack_ack_rics.len else { break; }
            slot.pending_qpack_acks[w] = slot.pending_qpack_acks[i];
            slot.pending_qpack_ack_rics[w] = slot.pending_qpack_ack_rics[i];
        }
        slot.pending_qpack_acks.resize(n - 1);
        slot.pending_qpack_ack_rics.resize(n - 1);
    }
}

inline fn consume_qpack_tx_prefix<B>(buf: B&, n_bytes: i64) -> bool {
    guard n_bytes >= 0 && n_bytes <= buf.len else { return false; }
    if n_bytes == 0 { return true; }
    let rem = buf.len - n_bytes;
    for i in rem {
        let src_i = i + n_bytes;
        guard i >= 0 && i < buf.len && src_i >= 0 && src_i < buf.len else { return false; }
        let b = buf[src_i];
        buf[i] = b;
    }
    guard rem >= 0 && rem <= buf.len else { return false; }
    core::secure_zeroize_slice(buf[rem..]);
    buf.resize(rem);
    return true;
}

// Peeks queued outbound QPACK Decoder Stream instructions from `sess` into `out` without clearing them.
fn h3_edge_peek_qpack_decoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    flush_pending_edge_qdec_tx(slot);
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    let n = buf.len;
    if n > 0 { out.append(buf[..]); }
    return n;
}

// Consumes `n_bytes` accepted from `qdec_tx_buf` and flushes any pending deferred instructions.
fn h3_edge_consume_qpack_decoder(sess: H3EdgeSession&, n_bytes: i64) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return n_bytes == 0; }
    guard consume_qpack_tx_prefix(g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf, n_bytes) else {
        return false;
    }
    flush_pending_edge_qdec_tx(slot);
    return true;
}

// Peeks queued outbound QPACK Encoder Stream instructions from `sess` into `out` without clearing them.
fn h3_edge_peek_qpack_encoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.allow_dynamic_qpack_enc {
        slot.allow_dynamic_qpack_enc = true;
        maybe_activate_edge_qpack_enc(slot);
    }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf;
    let n = buf.len;
    if n > 0 { out.append(buf[..]); }
    return n;
}

// Consumes `n_bytes` accepted from `qenc_tx_buf`.
fn h3_edge_consume_qpack_encoder(sess: H3EdgeSession&, n_bytes: i64) -> bool {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return false; }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], g_h3_edge_slots[slot_idx].value.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return n_bytes == 0; }
    return consume_qpack_tx_prefix(g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf, n_bytes);
}

// Drains queued outbound QPACK Decoder Stream instructions from `sess` into `out`.
fn h3_edge_drain_qpack_decoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    flush_pending_edge_qdec_tx(slot);
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qdec_tx_buf;
    let n = buf.len;
    if n > 0 {
        out.append(buf[..]);
        core::secure_zeroize_slice(buf[..]);
        buf.clear();
        flush_pending_edge_qdec_tx(slot);
    }
    return n;
}

// Drains queued outbound QPACK Encoder Stream instructions from `sess` into `out`.
fn h3_edge_drain_qpack_encoder(sess: H3EdgeSession&, out: u8[>..]&) -> i64 {
    let slot_idx, ok = resolve_h3_edge_slot(sess);
    guard ok && slot_idx >= 0 && slot_idx < g_h3_edge_slots.len else { return 0; }
    let slot .= g_h3_edge_slots[slot_idx].value;
    if !slot.allow_dynamic_qpack_enc {
        slot.allow_dynamic_qpack_enc = true;
        maybe_activate_edge_qpack_enc(slot);
    }
    let ub_idx = core::nest_lookup(g_h3_edge_uni_bufs[..], slot.uni_bufs_h);
    guard ub_idx >= 0 && ub_idx < g_h3_edge_uni_bufs.len else { return 0; }
    let buf .= g_h3_edge_uni_bufs[ub_idx].value.qenc_tx_buf;
    let n = buf.len;
    if n > 0 {
        out.append(buf[..]);
        core::secure_zeroize_slice(buf[..]);
        buf.clear();
    }
    return n;
}

// Encodes an HTTP/3 DATA frame of arbitrary length (including > 4 KiB payloads).
fn h3_edge_encode_data_frame(data: const u8[:], out_wire: u8[>..]&) -> bool {
    guard (data.len as u64) <= rfc::QUIC_VARINT_MAX else { return false; }
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { out_wire.resize(saved_len); };
    guard encode_data_frame(out_wire, data) else { return false; };
    committed = true;
    return true;
}

// Encodes a server-to-client HTTP/3 GOAWAY frame for `last_stream_id`.
// RFC 9114 Section 5.2: Connection Shutdown - Server GOAWAY carries a client-initiated bidi stream ID.
fn h3_edge_encode_goaway(last_stream_id: u64, out_wire: u8[..32]&) -> bool {
    if (last_stream_id & rfc::QUIC_STREAM_TYPE_MASK) != rfc::QUIC_CLIENT_BIDI_TYPE ||
       last_stream_id > rfc::QUIC_VARINT_MAX {
        return false;
    }
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { out_wire.resize(saved_len); };
    guard encode_goaway_frame(out_wire, last_stream_id) else { return false; };
    committed = true;
    return true;
}
