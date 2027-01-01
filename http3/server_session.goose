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

import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
import .edge_session_state;
import .edge_session_streams;
import .edge_session_events;
import .edge_session_response;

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
