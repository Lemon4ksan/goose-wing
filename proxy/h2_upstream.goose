// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Opt-in sans-IO HTTP/2 upstream client/multiplexer (RFC 9113, RFC 7541).
// Supports gRPC & Connect-RPC proxying, slow WAN stream fan-out, and
// full-duplex bidirectional HTTP/2 streaming over a pooled connection.
// ============================================================================
// HTTP/2 Upstream Client & Pool (proxy/h2_upstream.goose, RFC 9113, RFC 7541)
// ----------------------------------------------------------------------------
//   H2UpstreamConfig -> h2_upstream_open -> H2UpstreamSession
//     -> h2_upstream_open_stream / send_data / send_trailers / drain_wire
//     <- h2_upstream_feed <- h2_upstream_poll_event (Response* / GoAway)
//   H2UpstreamPool: h2_pool_bind_or_acquire -> release_stream / close / drain
//
// Usage:
//   var sess = proxy::h2_upstream_open(cfg);
//   defer proxy::h2_upstream_close(sess);
// ============================================================================
namespace wing_proxy;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import core.io.molt;
import rfc.http;
import rfc.h2;
import http.headers;
import http.response;
import http.early_hints;
import http.status_diagnostics;
import http2.framing;
import http2.frames_internal;
import http2.hpack;
import http2.hpack_internal;
import http2.connection;
import http2.internal;
import net.internal;
import net.transport;
import proxy.headers_internal;
import proxy.reverse_proxy;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace rfc = wing_rfc;

// ---- Public Constants & Limits ---------------------------------------------

const H2_UP_INVALID_IDX:            i32 = -1;
const H2_UP_WIRE_IN_CAP:            i64 = 16393;
const H2_UP_WIRE_OUT_CAP:           i64 = 147456;
const H2_UP_HEADER_BLOCK_CAP:       i64 = 65536;
const H2_UP_MAX_CHUNK_DATA:         i64 = 16384;
const H2_UP_MIN_REPLENISH:          i64 = 16384;
const H2_UP_MAX_STREAMS_CAP:        u32 = 128;
const H2_UP_RST_RING_CAP:           i64 = 128;
const H2_UP_HPACK_NEVER_INDEX_MASK: u8  = 0xF0;
const H2_UP_HPACK_NEVER_INDEX_TAG:  u8  = 0x10;
const H2_UP_ERR_LEN:                i64 = 4;
const H2_UP_GOAWAY_LEN:             i64 = 8;
const H2_UP_PING_LEN:               i64 = 8;
const H2_UP_RST_WIRE_LEN:           i64 = 13;
const H2_UP_PING_WIRE_LEN:          i64 = 17;
const H2_UP_GOAWAY_WIRE_LEN:        i64 = 17;
const H2_UP_SETTINGS_PAIR_LEN:      i64 = 6;
const H2_UP_PRIORITY_LEN:           i64 = 5;
const H2_UP_DEF_HDR_LIST:           u32 = 65536;
const H2_UP_HEADER_OVERHEAD_I64:    i64 = 32;
const H2_UP_PSEUDO_METHOD_BASE:     i64 = 39;
const H2_UP_PSEUDO_SCHEME_BASE:     i64 = 39;
const H2_UP_PSEUDO_PATH_BASE:       i64 = 37;
const H2_UP_PSEUDO_AUTH_BASE:       i64 = 42;
const H2_UP_TE_TRAILERS_SIZE:       i64 = 42;

// ---- Public Types ----------------------------------------------------------

// H2UpstreamTransport selects the expected HTTP/2 upstream wire transport checked by
// `h2_upstream_validate_alpn` (RFC 9113 Section 3). Default is `H2Tls`.
enum H2UpstreamTransport {
    // HTTP/2 over TLS; requires negotiated ALPN `"h2"`.
    H2Tls,
    // Cleartext HTTP/2 (h2c); does not require TLS ALPN `"h2"`.
    H2c,
}

// H2UpstreamStreamEnd controls whether opening an upstream HTTP/2 stream sets the
// `END_STREAM` flag on its initial `HEADERS` frame. Default is `OpenBody`.
enum H2UpstreamStreamEnd {
    // Leave the request stream open for subsequent `DATA` frames or trailers.
    OpenBody,
    // Set `END_STREAM` on the initial `HEADERS` frame (bodyless request).
    EndStream,
}

// H2UpstreamHeaderFilter selects whether request headers pass through full reverse-proxy
// filtering or direct header checks when opening an HTTP/2 upstream stream.
// Default is `ApplyProxyFilters`.
enum H2UpstreamHeaderFilter {
    // Run `filter_and_forward_headers` and `apply_max_forwards_policy` before encoding.
    ApplyProxyFilters,
    // Skip `filter_and_forward_headers` and `apply_max_forwards_policy` (validating framing
    // consistency instead). Still strips `host` (when `authority` is set), connection-specific,
    // hop-by-hop, cache-group (when disabled), and forwarded metadata headers during encoding.
    // Valid `te: trailers` is preserved and normalized; other `te` values fail encoding.
    DirectHeaders,
}

// H2UpstreamEventKind identifies the event stored in `H2UpstreamEvent` returned by
// `h2_upstream_poll_event`. Default sentinel is `None`.
enum H2UpstreamEventKind {
    // No event pending or sentinel default (also ignored when encountered in drain helpers).
    None,
    // Interim (1xx, e.g. 103) or final response `HEADERS` block received; `status_code` and
    // `headers` are populated. Check `status_code >= 200` for the final response.
    ResponseHead,
    // Response `DATA` payload chunk received; `data` points to the session's scratch buffer.
    ResponseData,
    // Response trailing `HEADERS` block received; `headers` holds trailer fields.
    ResponseTrailers,
    // Response stream ended cleanly (`END_STREAM` received).
    ResponseEnd,
    // `RST_STREAM` for `stream_id` (either received from the peer or sent locally on a
    // stream-level protocol error such as a zero `WINDOW_UPDATE` increment); `error_code` holds
    // the H2 error code.
    StreamReset,
    // Peer sent `GOAWAY`; `last_stream_id` and `error_code` report the peer shutdown state.
    GoAway,
    // Peer acknowledged a `PING` frame; `opaque_data` holds the echoed 8-byte payload.
    PingAck,
    // Connection-level protocol failure; caller should treat the session as failed and close.
    ProtocolError,
}

struct H2UpstreamConfig {
    // Expected transport (validated via h2_upstream_validate_alpn).
    transport:              H2UpstreamTransport = H2UpstreamTransport.H2Tls,
    initial_window_size:    u32                 = rfc::H2_DEFAULT_WINDOW_SIZE,
    max_concurrent_streams: u32                 = 128,
    // Local SETTINGS_MAX_FRAME_SIZE (bounded to 16384 to fit chunk buffers).
    max_frame_size:       u32    = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    max_header_list_size: u32    = H2_UP_DEF_HDR_LIST,
    send_proxy_config:    Config = Config { .. },
}

struct H2UpstreamEvent {
    kind:           H2UpstreamEventKind = H2UpstreamEventKind.None,
    stream_id:      u32                 = 0,
    status_code:    i32                 = 0,
    headers:        http::HeaderMap     = http::HeaderMap { .. },
    data:           const u8[:]         = "",
    end_stream:     bool                = false,
    error_code:     u32                 = 0,
    last_stream_id: u32                 = 0,
    opaque_data:    u8[8]               = [0; 8],
}

struct H2UpstreamSession {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

// ---- Thread-Local Pools ----------------------------------------------------

struct H2UpEventNode {
    kind:           H2UpstreamEventKind = H2UpstreamEventKind.None,
    stream_id:      u32                 = 0,
    status_code:    i32                 = 0,
    hdr_idx:        i32                 = H2_UP_INVALID_IDX,
    chunk_idx:      i32                 = H2_UP_INVALID_IDX,
    end_stream:     bool                = false,
    error_code:     u32                 = 0,
    last_stream_id: u32                 = 0,
    opaque_data:    u8[8]               = [0; 8],
}

struct H2UpDataChunk {
    len:  i64       = 0,
    data: u8[16384] = [0; 16384],
}

struct H2UpHeaderNode {
    hdr: http::HeaderMap = http::HeaderMap { .. },
}

struct H2UpSlot {
    cfg:                         H2UpstreamConfig    = H2UpstreamConfig { .. },
    conn:                        http2::Connection   = http2::new_h2_connection(0, H2_UP_DEF_HDR_LIST, false),
    peer_max_concurrent_streams: u32                 = 128,
    peer_max_frame_size:         u32                 = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    peer_max_header_list_size:   u32                 = H2_UP_DEF_HDR_LIST,
    peer_header_table_size:      u32                 = rfc::HPACK_DEFAULT_MAX_DYN_SIZE as u32,
    next_client_sid:             u32                 = 1,
    last_local_sid:              u32                 = 0,
    sent_goaway_last_sid:        u32                 = 0,
    local_goaway_sent:           bool                = false,
    protocol_failed:             bool                = false,
    empty_data_streak:           u32                 = 0,
    hpack_enc:                   http2::DynamicTable = http2::new_dynamic_table(rfc::HPACK_DEFAULT_MAX_DYN_SIZE),
    hpack_dec:                   http2::DynamicTable = http2::new_dynamic_table(rfc::HPACK_DEFAULT_MAX_DYN_SIZE),
    hpack_enc_pending_sz_update: bool                = false,
    hpack_enc_min_sz:            u64                 = rfc::HPACK_DEFAULT_MAX_DYN_SIZE,
    stream_ids:                  u32[128]            = [0; 128],
    stream_is_head:              u8[128]             = [0; 128],
    stream_interim_cnt:          u8[128]             = [0; 128],
    stream_expected_cl:          i64[128]            = [-1; 128],
    stream_tx_bytes:             i64[128]            = [0; 128],
    stream_unclaimed_id:         u32[128]            = [0; 128],
    stream_unclaimed_rx:         i64[128]            = [0; 128],
    local_rst_ring:              u32[128]            = [0; 128],
    local_rst_head:              i64                 = 0,
    wire_in:                     u8[..16393]         = [],
    wire_out:                    u8[..147456]        = [],
    ev_data_buf:                 u8[16384]           = [0; 16384],
    in_cont:                     bool                = false,
    cont_stream_id:              u32                 = 0,
    cont_end_stream:             bool                = false,
    cont_count:                  u32                 = 0,
    header_accum:                u8[..65536]         = [],
    ev_fifo:                     core::NestFifo      = core::NestFifo { .. },
}

var g_h2_up_slots: core::NestSlot<H2UpSlot>[>..] = [];
var g_h2_up_slots_fs = core::NestFreeState { .. };
var g_h2_up_events: core::NestSlot<H2UpEventNode>[>..] = [];
var g_h2_up_events_fs = core::NestFreeState { .. };
var g_h2_up_headers: core::NestSlot<H2UpHeaderNode>[>..] = [];
var g_h2_up_headers_fs = core::NestFreeState { .. };
var g_h2_up_chunks: core::NestSlot<H2UpDataChunk>[>..] = [];
var g_h2_up_chunks_fs = core::NestFreeState { .. };

// ---- Pool & Slot Helpers ---------------------------------------------------

fn resolve_up_slot_idx(sess: const H2UpstreamSession&) -> i64 {
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    return core::nest_lookup(g_h2_up_slots[..], h);
}

fn alloc_up_event(kind: H2UpstreamEventKind, sid: u32) -> i32 {
    let init = H2UpEventNode { kind: kind, stream_id: sid, .. };
    let h, ok = core::nest_arena_acquire(g_h2_up_events, g_h2_up_events_fs, 0, init);
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_h2_up_events.len else {
        return H2_UP_INVALID_IDX;
    }
    return h.slot_idx as! i32;
}

fn alloc_up_hdr() -> i32 {
    let h, ok = core::nest_arena_acquire(
        g_h2_up_headers, g_h2_up_headers_fs, 0, H2UpHeaderNode { .. },
    );
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_h2_up_headers.len else {
        return H2_UP_INVALID_IDX;
    }
    return h.slot_idx as! i32;
}

fn recycle_up_hdr(hdr_idx: i32) {
    let idx = hdr_idx as i64;
    guard idx >= 0 && idx < g_h2_up_headers.len else { return; }
    let ns .= g_h2_up_headers[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_h2_up_headers[..], g_h2_up_headers_fs, h) { node =>
        core::secure_zeroize_slice(node.hdr.raw_buf[..]);
        node.hdr = http::HeaderMap { .. };
    };
}

fn alloc_up_chunk(data: const u8[:]) -> i32 {
    guard data.len <= H2_UP_MAX_CHUNK_DATA else { return H2_UP_INVALID_IDX; }
    let h, ok = core::nest_arena_acquire(
        g_h2_up_chunks, g_h2_up_chunks_fs, 0, H2UpDataChunk { .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_up_chunks.len else {
        return H2_UP_INVALID_IDX;
    }
    let ch .= g_h2_up_chunks[idx].value;
    ch.len = data.len;
    ch.data[..data.len].copy_from(data);
    return idx as! i32;
}

fn recycle_up_chunk(chunk_idx: i32) {
    let idx = chunk_idx as i64;
    guard idx >= 0 && idx < g_h2_up_chunks.len else { return; }
    let ns .= g_h2_up_chunks[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_h2_up_chunks[..], g_h2_up_chunks_fs, h) { ch =>
        let ch_len = ch.len;
        if ch_len > 0 && ch_len <= ch.data.len {
            core::secure_zeroize_slice(ch.data[..ch_len]);
        }
        ch.len = 0;
    };
}

fn recycle_up_event_node(ev_idx: i32) {
    let idx = ev_idx as i64;
    guard idx >= 0 && idx < g_h2_up_events.len else { return; }
    let ns .= g_h2_up_events[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let hdr_i = ns.value.hdr_idx;
    let chk_i = ns.value.chunk_idx;
    let ok = core::nest_release_with(g_h2_up_events[..], g_h2_up_events_fs, h) { node =>
        node.hdr_idx = H2_UP_INVALID_IDX;
        node.chunk_idx = H2_UP_INVALID_IDX;
        node.kind = H2UpstreamEventKind.None;
    };
    guard ok else { return; }
    if hdr_i != H2_UP_INVALID_IDX {
        recycle_up_hdr(hdr_i);
    }
    if chk_i != H2_UP_INVALID_IDX {
        recycle_up_chunk(chk_i);
    }
}

fn push_up_event(slot: H2UpSlot&, ev_idx: i32) {
    let idx = ev_idx as i64;
    guard idx >= 0 && idx < g_h2_up_events.len else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: g_h2_up_events[idx].molt.generation };
    let _ = core::nest_fifo_push(g_h2_up_events[..], slot.ev_fifo, h);
}

// Reclaims empty upstream event/header/chunk arena backing arrays while preserving `next_gen`
// for ABA safety (caller holds pool lock).
// Defense(h2-up-ev-slice-lifetime): Keeps `g_h2_up_slots` arena backing alive across close because
// `h2_upstream_poll_event` returns `ev.data` slices into `slot.ev_data_buf` (§5.1); slot buffers
// are zeroized and reset on release in `h2_upstream_close`.
fn h2_upstream_trim_pools_locked() -> bool {
    var trimmed = false;
    if g_h2_up_events_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_up_events, g_h2_up_events_fs) > 0 { trimmed = true; }
    }
    if g_h2_up_headers_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_up_headers, g_h2_up_headers_fs) > 0 { trimmed = true; }
    }
    if g_h2_up_chunks_fs.live_count == 0 {
        if core::nest_arena_trim(g_h2_up_chunks, g_h2_up_chunks_fs) > 0 { trimmed = true; }
    }
    return trimmed;
}

fn emit_up_frame(
    slot:       H2UpSlot&,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
    payload:    const u8[:],
) -> bool {
    let need = goose_core::add_sat_i64(rfc::H2_FRAME_HEADER_LEN, payload.len);
    if goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len) < need {
        return false;
    }
    let saved_len = slot.wire_out.len;
    let fh = http2::FrameHeader {
        length:     payload.len as u32,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream_id,
    };
    http2::encode_frame_header_to(fh, slot.wire_out);
    if payload.len > 0 && !slot.wire_out.try_append(payload) {
        slot.wire_out.resize(saved_len);
        return false;
    }
    return true;
}

fn append_setting_pair(buf: u8[..32]&, id: u16, val: u32) {
    buf.append_u16_be(id);
    buf.append_u32_be(val);
}

// RFC 9113 Section 6.9.2: Initial Flow-Control Window Size - expand connection receive window
// via a stream-0 WINDOW_UPDATE frame when initial_window_size exceeds the 64 KiB default.
inline fn emit_up_initial_conn_window_update(slot: H2UpSlot&) -> bool {
    guard slot.cfg.initial_window_size > rfc::H2_DEFAULT_WINDOW_SIZE else { return true; }
    let delta = slot.cfg.initial_window_size - rfc::H2_DEFAULT_WINDOW_SIZE;
    guard emit_up_win_update(slot, 0, delta) else { return false; }
    slot.conn.conn_recv_window = goose_core::add_sat_i64(slot.conn.conn_recv_window, delta);
    return true;
}

// RFC 9113 Section 3.4: HTTP/2 Connection Preface - emit client preface and initial SETTINGS.
fn emit_up_initial_preface(slot: H2UpSlot&) -> bool {
    guard slot.wire_out.try_append(rfc::H2_CLIENT_PREFACE[..]) else {
        return false;
    }
    var params: u8[..32] = [];
    // RFC 9113 Section 6.5.2: Defined Settings - disable server push with ENABLE_PUSH = 0.
    append_setting_pair(params, rfc::H2_SETTING_ENABLE_PUSH, 0);
    append_setting_pair(params, rfc::H2_SETTING_MAX_CONCURRENT_STREAMS, slot.cfg.max_concurrent_streams);
    append_setting_pair(params, rfc::H2_SETTING_INITIAL_WINDOW_SIZE, slot.cfg.initial_window_size);
    append_setting_pair(params, rfc::H2_SETTING_MAX_FRAME_SIZE, slot.cfg.max_frame_size);
    append_setting_pair(params, rfc::H2_SETTING_MAX_HEADER_LIST_SIZE, slot.cfg.max_header_list_size);
    return emit_up_frame(slot, rfc::H2_FRAME_SETTINGS, 0, 0, params[..])
        && emit_up_initial_conn_window_update(slot);
}

fn emit_up_goaway_wire(slot: H2UpSlot&, error_code: u32) -> bool {
    if goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len) < H2_UP_GOAWAY_WIRE_LEN {
        return false;
    }
    var p: u8[..8] = [];
    p.append_u32_be(slot.sent_goaway_last_sid & rfc::H2_MAX_STREAM_ID);
    p.append_u32_be(error_code);
    return emit_up_frame(slot, rfc::H2_FRAME_GOAWAY, 0, 0, p[..]);
}

fn fail_up_conn(slot: H2UpSlot&, error_code: u32) -> bool {
    guard !slot.protocol_failed else {
        return false;
    }
    slot.protocol_failed = true;
    if !slot.local_goaway_sent {
        slot.local_goaway_sent = true;
        let _ = emit_up_goaway_wire(slot, error_code);
    }
    let ev_idx = alloc_up_event(H2UpstreamEventKind.ProtocolError, 0);
    guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
        return false;
    }
    g_h2_up_events[ev_idx].value.error_code = error_code;
    push_up_event(slot, ev_idx);
    return false;
}

fn clamp_up_config(raw: const H2UpstreamConfig&) -> H2UpstreamConfig {
    var out = raw;
    if out.initial_window_size > rfc::H2_MAX_WINDOW_SIZE {
        out.initial_window_size = rfc::H2_MAX_WINDOW_SIZE;
    }
    out.max_concurrent_streams = clamp(out.max_concurrent_streams, 1, H2_UP_MAX_STREAMS_CAP);
    out.max_frame_size = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    if out.max_header_list_size == 0 {
        out.max_header_list_size = H2_UP_DEF_HDR_LIST;
    }
    return out;
}

fn wipe_up_slot_buffers(slot: H2UpSlot&) {
    let _ = http2::update_dynamic_table_max_size(slot.hpack_enc, 0);
    let _ = http2::update_dynamic_table_max_size(slot.hpack_dec, 0);
    core::secure_zeroize_slice(slot.hpack_enc.arena[..]);
    core::secure_zeroize_slice(slot.hpack_dec.arena[..]);
    core::secure_zeroize_slice(slot.wire_in[..]);
    core::secure_zeroize_slice(slot.wire_out[..]);
    core::secure_zeroize_slice(slot.header_accum[..]);
    core::secure_zeroize_slice(slot.ev_data_buf[..]);
    slot.wire_in.clear();
    slot.wire_out.clear();
    slot.header_accum.clear();
}

fn reset_up_slot(slot: H2UpSlot&, raw_cfg: const H2UpstreamConfig&) {
    let cfg = clamp_up_config(raw_cfg);
    wipe_up_slot_buffers(slot);
    slot = H2UpSlot {
        cfg:                         cfg,
        conn:                        http2::new_h2_connection(0, cfg.max_header_list_size, false),
        peer_max_concurrent_streams: H2_UP_MAX_STREAMS_CAP,
        peer_max_header_list_size:   cfg.max_header_list_size,
        ..
    };
    slot.conn.is_server = false;
    slot.conn.enable_push = false;
    slot.conn.local_max_frame_size = cfg.max_frame_size;
}

// ---- Lifecycle & Wire Drain API --------------------------------------------

// Opens a pooled upstream HTTP/2 client session and queues client connection preface + SETTINGS.
fn h2_upstream_open(cfg: H2UpstreamConfig) -> H2UpstreamSession {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let h, ok = core::nest_arena_acquire(
        g_h2_up_slots, g_h2_up_slots_fs, 0, H2UpSlot { .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_up_slots.len else {
        return H2UpstreamSession { .. };
    }
    let slot .= g_h2_up_slots[idx].value;
    reset_up_slot(slot, cfg);
    let _ = emit_up_initial_preface(slot);
    return H2UpstreamSession { slot_idx: idx, generation: h.generation };
}

// Idempotently closes an upstream session, wiping sensitive state and recycling pooled nodes.
fn h2_upstream_close(sess: H2UpstreamSession&) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let h = core::NestHandle { slot_idx: sess.slot_idx, generation: sess.generation };
    let slot_idx = resolve_up_slot_idx(sess);
    sess = H2UpstreamSession { .. };
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else { return; }
    let slot .= g_h2_up_slots[slot_idx].value;
    var cur_h, has_ev = core::nest_fifo_pop(g_h2_up_events[..], slot.ev_fifo);
    while has_ev {
        recycle_up_event_node(cur_h.slot_idx as! i32);
        cur_h, has_ev = core::nest_fifo_pop(g_h2_up_events[..], slot.ev_fifo);
    }
    let ok = core::nest_release_with(g_h2_up_slots[..], g_h2_up_slots_fs, h) { v =>
        wipe_up_slot_buffers(v);
        v = H2UpSlot { .. };
    };
    guard ok else { return; }
    if g_h2_up_slots_fs.live_count == 0 {
        let _ = h2_upstream_trim_pools_locked();
    }
}

fn fill_up_event_from_node(
    node:        const H2UpEventNode&,
    out_ev:      H2UpstreamEvent&,
    ev_data_buf: u8[16384]&,
) {
    out_ev = H2UpstreamEvent {
        kind:           node.kind,
        stream_id:      node.stream_id,
        status_code:    node.status_code,
        end_stream:     node.end_stream,
        error_code:     node.error_code,
        last_stream_id: node.last_stream_id,
        opaque_data:    node.opaque_data,
        ..
    };
    let hdr_idx = node.hdr_idx;
    if hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len {
        out_ev.headers = g_h2_up_headers[hdr_idx].value.hdr;
    }
    let chunk_idx = node.chunk_idx;
    if chunk_idx >= 0 && chunk_idx < g_h2_up_chunks.len {
        let ch .= g_h2_up_chunks[chunk_idx].value;
        let clen = ch.len;
        if clen > 0 && clen <= H2_UP_MAX_CHUNK_DATA && clen <= ch.data.len && clen <= ev_data_buf.len {
            ev_data_buf[..clen].copy_from(ch.data[..clen]);
            out_ev.data = ev_data_buf[..clen];
        }
    }
}

// Polls the next buffered upstream event into `out_ev`, releasing internal pool resources.
fn h2_upstream_poll_event(sess: H2UpstreamSession&, out_ev: H2UpstreamEvent&) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    out_ev = H2UpstreamEvent { .. };
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else { return false; }
    let slot .= g_h2_up_slots[slot_idx].value;
    let ev_h, has_ev = core::nest_fifo_pop(g_h2_up_events[..], slot.ev_fifo);
    guard has_ev && ev_h.slot_idx >= 0 && ev_h.slot_idx < g_h2_up_events.len else { return false; }
    let ev_idx = ev_h.slot_idx as! i32;
    fill_up_event_from_node(g_h2_up_events[ev_idx].value, out_ev, slot.ev_data_buf);
    recycle_up_event_node(ev_idx);
    return true;
}

inline fn pop_up_event_for_stream(
    slot:      H2UpSlot&,
    stream_id: u32,
    out_ev:    H2UpstreamEvent&,
    data_buf:  u8[16384]&,
) -> bool {
    let ev_h, has_ev = core::nest_fifo_unlink_if(g_h2_up_events[..], slot.ev_fifo) { node =>
        node.stream_id == stream_id
    };
    let idx = ev_h.slot_idx;
    guard has_ev && idx >= 0 && idx < g_h2_up_events.len else { return false; }
    fill_up_event_from_node(g_h2_up_events[idx].value, out_ev, data_buf);
    recycle_up_event_node(idx as! i32);
    return true;
}

// Reclaims unread per-stream events and 16 KiB data chunks (including trailing ResponseEnd
// after ResponseData(end_stream=true)) so pooled keep-alive H2 conns do not leak NestArena nodes.
fn purge_up_stream_events_locked(slot: H2UpSlot&, stream_id: u32) {
    loop {
        let ev_h, has_ev = core::nest_fifo_unlink_if(g_h2_up_events[..], slot.ev_fifo) { node =>
            node.stream_id == stream_id
        };
        let idx = ev_h.slot_idx;
        guard has_ev && idx >= 0 && idx < g_h2_up_events.len else { break; }
        recycle_up_event_node(idx as! i32);
    }
}

fn h2_upstream_purge_stream_events(sess: H2UpstreamSession&, stream_id: u32) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else { return; }
    purge_up_stream_events_locked(g_h2_up_slots[slot_idx].value, stream_id);
}

// Polls the next buffered event specifically for `stream_id` (copying payload into caller `data_buf`).
fn h2_upstream_poll_stream_event(
    sess:      H2UpstreamSession&,
    stream_id: u32,
    out_ev:    H2UpstreamEvent&,
    data_buf:  u8[16384]&,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    out_ev = H2UpstreamEvent { .. };
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else { return false; }
    let slot .= g_h2_up_slots[slot_idx].value;
    if pop_up_event_for_stream(slot, stream_id, out_ev, data_buf) {
        return true;
    }
    if slot.protocol_failed {
        out_ev = H2UpstreamEvent { kind: H2UpstreamEventKind.ProtocolError, .. };
        return true;
    }
    if slot.conn.goaway_received && stream_id > slot.conn.goaway_last_stream_id {
        out_ev = H2UpstreamEvent {
            kind:           H2UpstreamEventKind.GoAway,
            last_stream_id: slot.conn.goaway_last_stream_id,
            error_code:     slot.conn.goaway_error_code,
            ..
        };
        return true;
    }
    return false;
}

// Drains queued outbound HTTP/2 wire bytes into `out`, returning the byte count transferred.
fn h2_upstream_drain_wire(sess: H2UpstreamSession&, out: u8[>..]&) -> i64 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return 0;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    let n = slot.wire_out.len;
    if n == 0 {
        return 0;
    }
    out.append(slot.wire_out[..n]);
    slot.wire_out.clear();
    return n;
}

fn h2_upstream_can_open_stream(sess: const H2UpstreamSession&) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    if slot.protocol_failed || slot.local_goaway_sent || slot.conn.goaway_received {
        return false;
    }
    if slot.next_client_sid > rfc::H2_MAX_STREAM_ID {
        return false;
    }
    let active = slot.conn.active_stream_count;
    if active >= slot.peer_max_concurrent_streams || active >= slot.cfg.max_concurrent_streams {
        return false;
    }
    return active < H2_UP_MAX_STREAMS_CAP;
}

fn h2_upstream_active_streams(sess: const H2UpstreamSession&) -> u32 {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 else {
        return 0;
    }
    return g_h2_up_slots[slot_idx].value.conn.active_stream_count;
}

fn h2_upstream_is_draining(sess: const H2UpstreamSession&) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return true;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    return slot.conn.goaway_received || slot.local_goaway_sent || slot.protocol_failed;
}

// Validates the negotiated ALPN token against the session's configured H2UpstreamTransport.
fn h2_upstream_validate_alpn(sess: const H2UpstreamSession&, alpn: const u8[:]) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 else {
        return false;
    }
    let transport = g_h2_up_slots[slot_idx].value.cfg.transport;
    if transport == H2UpstreamTransport.H2Tls {
        return alpn == "h2";
    }
    return alpn.len == 0 || alpn == "h2c";
}

// ---- Stream Allocation & Reset Ring Helpers --------------------------------

fn record_local_rst_sid(slot: H2UpSlot&, sid: u32) {
    let head = slot.local_rst_head & 127;
    slot.local_rst_ring[head] = sid;
    slot.local_rst_head = goose_core::add_sat_i64(head, 1) & 127;
}

fn is_in_local_rst_ring(slot: const H2UpSlot&, sid: u32) -> bool {
    for i in H2_UP_RST_RING_CAP {
        if slot.local_rst_ring[i] == sid {
            return true;
        }
    }
    return false;
}

fn clear_up_stream_meta(slot: H2UpSlot&, s_idx: i64) {
    if s_idx >= 0 && s_idx < 128 {
        slot.stream_ids[s_idx] = 0;
        slot.stream_is_head[s_idx] = 0;
        slot.stream_interim_cnt[s_idx] = 0;
        slot.stream_expected_cl[s_idx] = -1;
        slot.stream_tx_bytes[s_idx] = 0;
        slot.stream_unclaimed_id[s_idx] = 0;
        slot.stream_unclaimed_rx[s_idx] = 0;
    }
}

fn close_and_reset_up_stream(slot: H2UpSlot&, s_idx: i32, sid: u32) {
    clear_up_stream_meta(slot, s_idx);
    http2::close_local_stream(slot.conn, sid);
    http2::reset_stream(slot.conn, sid);
}

fn open_up_client_stream(slot: H2UpSlot&, sid: u32, end_stream: bool) -> i32, bool {
    let _, exists = http2::find_stream_idx(slot.conn, sid);
    guard !exists && slot.conn.active_stream_count < H2_UP_MAX_STREAMS_CAP else {
        return -1, false;
    }
    http2::open_stream(slot.conn, sid, false);
    let s_idx, found = http2::find_stream_idx(slot.conn, sid);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len && s_idx < 128 else {
        return -1, false;
    }
    let st .= slot.conn.streams[s_idx];
    st.state = if end_stream { http2::StreamState.HalfClosedLocal } else { http2::StreamState.Open };
    st.headers_received = false;
    st.trailers_received = false;
    st.status_code = 0;
    st.declared_content_length = -1;
    st.received_data_bytes = 0;
    st.recv_window = slot.cfg.initial_window_size;
    slot.last_local_sid = sid;
    slot.conn.last_local_stream_id = sid;
    slot.stream_ids[s_idx] = sid;
    slot.stream_unclaimed_id[s_idx] = sid;
    slot.stream_unclaimed_rx[s_idx] = 0;
    return s_idx, true;
}

fn close_up_streams_above(slot: H2UpSlot&, last_sid: u32) {
    for i in 128 {
        let sid = slot.stream_ids[i];
        if sid != 0 && sid > last_sid {
            let s_idx, found = http2::find_stream_idx(slot.conn, sid);
            if found && s_idx >= 0 {
                close_and_reset_up_stream(slot, i as i32, sid);
            } else {
                clear_up_stream_meta(slot, i);
            }
        }
    }
}

// ---- Request Validation, Proxy Filtering & HPACK Encoding ------------------

fn validate_up_request_target(
    method:    const u8[:],
    scheme:    const u8[:],
    authority: const u8[:],
    path:      const u8[:],
) -> bool {
    guard h2_internal::is_valid_h2_token(method) else {
        return false;
    }
    if method == "CONNECT" {
        return h2_internal::is_valid_connect_authority(authority);
    }
    if path == "*" && method != "OPTIONS" {
        return false;
    }
    guard http2::is_valid_scheme(scheme) && http2::is_valid_path(path) else {
        return false;
    }
    if authority.len > 0 && !http2::is_valid_authority(authority) {
        return false;
    }
    return true;
}

fn has_sensitive_in_map(hdrs: const http::HeaderMap&, lower_name: const u8[:]) -> bool {
    for &e in hdrs.entries {
        if http::is_sensitive(e) && http::entry_name(hdrs, e).eq_ascii_fold(lower_name) {
            return true;
        }
    }
    return false;
}

fn validate_incoming_req_headers(hdrs: const http::HeaderMap&) -> bool {
    for &e in hdrs.entries {
        let name = http::entry_name(hdrs, e);
        let val = http::entry_value(hdrs, e);
        guard name.len > 0 && name[0] != ':' else {
            return false;
        }
        var low_buf: u8[..256] = [];
        guard name.len <= 256 else {
            return false;
        }
        name.to_lower_ascii(low_buf);
        guard http2::validate_field_syntax(low_buf[..], val) else {
            return false;
        }
        if low_buf[..] == "te" {
            let trimmed = val.trim_lws();
            guard trimmed.eq_ascii_fold("trailers") else {
                return false;
            }
        }
    }
    return true;
}

fn should_skip_h2_req_header(
    raw_hdrs:      const http::HeaderMap&,
    low_name:      const u8[:],
    authority:     const u8[:],
    header_filter: H2UpstreamHeaderFilter,
    proxy_cfg:     const Config&,
) -> bool {
    if authority.len > 0 && low_name == "host" {
        return true;
    }
    if low_name == "te" {
        return true;
    }
    if header_filter == H2UpstreamHeaderFilter.DirectHeaders && proxy::is_forwarded_metadata_header(low_name) {
        return true;
    }
    if !proxy_cfg.forward_cache_groups && proxy_internal::is_cache_group_header(low_name) {
        return true;
    }
    if !proxy_cfg.underscores_in_headers && goose_core::index_of_byte(low_name, '_') >= 0 {
        return true;
    }
    if rfc::is_connection_specific_header(low_name) || http::is_hop_by_hop_header_name(low_name) {
        return true;
    }
    if http::is_token_in_connection_header_map(raw_hdrs, low_name)
        && !http::is_protected_end_to_end_header(low_name) {
        return true;
    }
    return false;
}

fn calc_up_request_list_size(
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    src_hdrs:      const http::HeaderMap&,
    raw_hdrs:      const http::HeaderMap&,
    header_filter: H2UpstreamHeaderFilter,
    proxy_cfg:     const Config&,
) -> i64 {
    var total = goose_core::add_sat_i64(H2_UP_PSEUDO_METHOD_BASE, method.len);
    if method != "CONNECT" {
        total = goose_core::add_sat_i64(total, goose_core::add_sat_i64(H2_UP_PSEUDO_SCHEME_BASE, scheme.len));
        total = goose_core::add_sat_i64(total, goose_core::add_sat_i64(H2_UP_PSEUDO_PATH_BASE, path.len));
    }
    if authority.len > 0 {
        total = goose_core::add_sat_i64(total, goose_core::add_sat_i64(H2_UP_PSEUDO_AUTH_BASE, authority.len));
    }
    for &e in src_hdrs.entries {
        let raw_name = http::entry_name(src_hdrs, e);
        var low_buf: u8[..256] = [];
        raw_name.to_lower_ascii(low_buf);
        if !should_skip_h2_req_header(src_hdrs, low_buf[..], authority, header_filter, proxy_cfg) {
            let v = http::entry_value(src_hdrs, e);
            total += H2_UP_HEADER_OVERHEAD_I64 + low_buf.len + v.len;
        }
    }
    if http::has_header(raw_hdrs, "te") {
        total = goose_core::add_sat_i64(total, H2_UP_TE_TRAILERS_SIZE);
    }
    return total;
}

fn validate_up_te_headers(hdrs: const http::HeaderMap&) -> bool, bool {
    var has_te = false;
    for &e in hdrs.entries {
        if http::entry_name(hdrs, e).eq_ascii_fold("te") {
            let trimmed = http::entry_value(hdrs, e).trim_lws();
            guard trimmed.eq_ascii_fold("trailers") else {
                return false, false;
            }
            has_te = true;
        }
    }
    return has_te, true;
}

fn encode_up_request_entries(
    enc:           http2::DynamicTable&,
    src_hdrs:      const http::HeaderMap&,
    raw_hdrs:      const http::HeaderMap&,
    authority:     const u8[:],
    header_filter: H2UpstreamHeaderFilter,
    proxy_cfg:     const Config&,
    out:           u8[..65536]&,
) -> bool {
    let max_tbl = enc.current_max_size as i64;
    for &e in src_hdrs.entries {
        let raw_name = http::entry_name(src_hdrs, e);
        let val = http::entry_value(src_hdrs, e);
        var low_buf: u8[..256] = [];
        guard raw_name.len <= 256 else {
            return false;
        }
        raw_name.to_lower_ascii(low_buf);
        let low_name = low_buf[..];
        if should_skip_h2_req_header(src_hdrs, low_name, authority, header_filter, proxy_cfg) {
            continue;
        }
        let sens = http::is_sensitive(e)
            || has_sensitive_in_map(raw_hdrs, low_name)
            || http::is_heuristic_sensitive_header(low_name);
        // RFC 7541 Section 6.2.3: Literal Header Field Never Indexed - enforce NeverIndexed for sensitive fields.
        let mode = if sens {
            http2::HpackIndexing.NeverIndexed
        } else {
            http2::select_hpack_indexing(low_name, val, max_tbl)
        };
        guard http2::encode_hpack_field(enc, out, low_name, val, mode, true) else {
            return false;
        }
    }
    // RFC 9113 Section 8.2.2: Connection-Specific Header Fields - reject any TE value other than `trailers`.
    let has_te, te_valid = validate_up_te_headers(raw_hdrs);
    guard te_valid else { return false; }
    if has_te {
        let mode = http2::select_hpack_indexing("te", "trailers", max_tbl);
        guard http2::encode_hpack_field(enc, out, "te", "trailers", mode, true) else {
            return false;
        }
    }
    return true;
}

// RFC 7541 Section 6.3: Dynamic Table Size Update - emit pending encoder size transitions before fields.
fn emit_up_hpack_table_updates(slot: H2UpSlot&, out: u8[..65536]&) -> bool {
    if !slot.hpack_enc_pending_sz_update {
        return true;
    }
    let target_sz = slot.hpack_enc.current_max_size;
    if slot.hpack_enc_min_sz < target_sz {
        guard rfc::hpack_encode_int(out, slot.hpack_enc_min_sz, 5, 0x20) else {
            return false;
        }
    }
    guard rfc::hpack_encode_int(out, target_sz, 5, 0x20) else {
        return false;
    }
    slot.hpack_enc_pending_sz_update = false;
    slot.hpack_enc_min_sz = target_sz;
    return true;
}

fn encode_up_request_block(
    enc:           http2::DynamicTable&,
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    src_hdrs:      const http::HeaderMap&,
    raw_hdrs:      const http::HeaderMap&,
    header_filter: H2UpstreamHeaderFilter,
    proxy_cfg:     const Config&,
    out:           u8[..65536]&,
) -> bool {
    guard http2::encode_hpack_field(enc, out, ":method", method, http2::HpackIndexing.Incremental, true) else {
        return false;
    }
    if method != "CONNECT" {
        guard http2::encode_hpack_field(enc, out, ":scheme", scheme, http2::HpackIndexing.Incremental, true) else {
            return false;
        }
    }
    if authority.len > 0 {
        guard http2::encode_hpack_field(
            enc,
            out,
            ":authority",
            authority,
            http2::HpackIndexing.Incremental,
            true,
        ) else {
            return false;
        }
    }
    if method != "CONNECT" {
        guard http2::encode_hpack_field(enc, out, ":path", path, http2::HpackIndexing.Incremental, true) else {
            return false;
        }
    }
    return encode_up_request_entries(enc, src_hdrs, raw_hdrs, authority, header_filter, proxy_cfg, out);
}

// RFC 9113 Section 6.2: HEADERS - fragment encoded header blocks into HEADERS and CONTINUATION frames.
fn emit_up_header_fragments(
    slot:        H2UpSlot&,
    sid:         u32,
    hpack_bytes: const u8[:],
    end_stream:  bool,
) -> bool {
    let saved_len = slot.wire_out.len;
    var committed = false;
    defer if !committed {
        slot.wire_out.resize(saved_len);
    };
    let max_frag = slot.peer_max_frame_size as i64;
    var rem = hpack_bytes;
    var first = true;
    while first || rem.len > 0 {
        let frag_len = min(rem.len, max_frag);
        let is_last = (frag_len == rem.len);
        let ftype = if first { rfc::H2_FRAME_HEADERS } else { rfc::H2_FRAME_CONTINUATION };
        var flags: u8 = if is_last { rfc::H2_FLAG_END_HEADERS } else { 0 };
        if first && end_stream {
            flags |= rfc::H2_FLAG_END_STREAM;
        }
        guard emit_up_frame(slot, ftype, flags, sid, rem[..frag_len]) else {
            return false;
        }
        rem = rem[frag_len..];
        first = false;
    }
    committed = true;
    return true;
}

fn open_up_stream_with_hdrs(
    slot:          H2UpSlot&,
    sid:           u32,
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    src_hdrs:      const http::HeaderMap&,
    raw_hdrs:      const http::HeaderMap&,
    end_stream:    bool,
    header_filter: H2UpstreamHeaderFilter,
) -> u32, bool {
    let max_list: i64 = min(slot.peer_max_header_list_size, slot.cfg.max_header_list_size);
    var expected_cl: i64 = -1;
    if http::has_header(raw_hdrs, "content-length") {
        let parsed_cl, ok_cl = http::validate_content_length_value(http::get_header(raw_hdrs, "content-length"));
        guard ok_cl && (!end_stream || parsed_cl == 0) else {
            return 0, false;
        }
        expected_cl = parsed_cl;
    }
    guard calc_up_request_list_size(
        method, scheme, authority, path, src_hdrs, raw_hdrs, header_filter, slot.cfg.send_proxy_config,
    ) <= max_list else {
        return 0, false;
    }
    let saved_enc = slot.hpack_enc;
    let saved_pending = slot.hpack_enc_pending_sz_update;
    let saved_min_sz = slot.hpack_enc_min_sz;
    let saved_wire = slot.wire_out.len;
    var hpack_buf: u8[..65536] = [];
    var committed = false;
    defer if !committed {
        slot.hpack_enc = saved_enc;
        slot.hpack_enc_pending_sz_update = saved_pending;
        slot.hpack_enc_min_sz = saved_min_sz;
        slot.wire_out.resize(saved_wire);
    };
    guard emit_up_hpack_table_updates(slot, hpack_buf) else {
        return 0, false;
    }
    guard encode_up_request_block(
        slot.hpack_enc,
        method,
        scheme,
        authority,
        path,
        src_hdrs,
        raw_hdrs,
        header_filter,
        slot.cfg.send_proxy_config,
        hpack_buf,
    ) else {
        return 0, false;
    }
    guard emit_up_header_fragments(slot, sid, hpack_buf[..], end_stream) else {
        return 0, false;
    }
    let s_idx, ok_open = open_up_client_stream(slot, sid, end_stream);
    guard ok_open && s_idx >= 0 && s_idx < 128 else {
        return 0, false;
    }
    slot.next_client_sid = goose_core::add_sat_u32(slot.next_client_sid, 2);
    slot.stream_is_head[s_idx] = if method == "HEAD" { 1 } else { 0 };
    slot.stream_interim_cnt[s_idx] = 0;
    slot.stream_expected_cl[s_idx] = expected_cl;
    slot.stream_tx_bytes[s_idx] = 0;
    committed = true;
    return sid, true;
}

// Opens a client-initiated odd stream, applies proxy filtering, and encodes HEADERS/CONTINUATION.
fn h2_upstream_open_stream(
    sess:          H2UpstreamSession&,
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    in_headers:    const http::HeaderMap&,
    client_ip:     const u8[:],
    stream_end:    H2UpstreamStreamEnd    = H2UpstreamStreamEnd.OpenBody,
    header_filter: H2UpstreamHeaderFilter = H2UpstreamHeaderFilter.ApplyProxyFilters,
) -> u32, bool {
    guard validate_up_request_target(method, scheme, authority, path) else {
        return 0, false;
    }
    guard validate_incoming_req_headers(in_headers) else {
        return 0, false;
    }
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return 0, false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    guard !slot.protocol_failed && !slot.local_goaway_sent && !slot.conn.goaway_received else {
        return 0, false;
    }
    let sid = slot.next_client_sid;
    guard sid <= rfc::H2_MAX_STREAM_ID && (sid & 1) == 1 else {
        return 0, false;
    }
    let active = slot.conn.active_stream_count;
    guard active < slot.peer_max_concurrent_streams && active < slot.cfg.max_concurrent_streams else {
        return 0, false;
    }
    let end_stream = (stream_end == H2UpstreamStreamEnd.EndStream);
    if header_filter == H2UpstreamHeaderFilter.DirectHeaders {
        guard proxy_internal::has_consistent_framing_headers_slices(
            in_headers, in_headers.entries[..0], "",
        ) else {
            return 0, false;
        }
        return open_up_stream_with_hdrs(
            slot, sid, method, scheme, authority, path, in_headers, in_headers, end_stream, header_filter,
        );
    }
    var filtered = http::HeaderMap { .. };
    guard filter_and_forward_headers(
        in_headers,
        filtered,
        client_ip,
        scheme,
        authority,
        slot.cfg.send_proxy_config,
        method,
    ) else {
        return 0, false;
    }
    guard proxy_internal::apply_max_forwards_policy(method, filtered) == ProxyPrepareStatus.Ok else {
        return 0, false;
    }
    return open_up_stream_with_hdrs(
        slot, sid, method, scheme, authority, path, filtered, in_headers, end_stream, header_filter,
    );
}

// ---- Outbound DATA, Trailers, Control Frames -------------------------------

fn finish_up_local_end(slot: H2UpSlot&, s_idx: i32, sid: u32) {
    guard s_idx >= 0 && s_idx < slot.conn.streams.len else { return; }
    let st .= slot.conn.streams[s_idx];
    if st.state == http2::StreamState.HalfClosedRemote {
        clear_up_stream_meta(slot, s_idx);
        http2::close_local_stream(slot.conn, sid);
        return;
    }
    st.state = http2::StreamState.HalfClosedLocal;
}

fn can_send_on_up_stream(slot: const H2UpSlot&, stream_id: u32) -> i32, bool {
    if slot.protocol_failed || stream_id == 0 {
        return -1, false;
    }
    if slot.conn.goaway_received && stream_id > slot.conn.goaway_last_stream_id {
        return -1, false;
    }
    let s_idx, found = http2::find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else {
        return -1, false;
    }
    let state = slot.conn.streams[s_idx].state;
    guard state == http2::StreamState.Open || state == http2::StreamState.HalfClosedRemote else {
        return -1, false;
    }
    return s_idx, true;
}

fn send_up_empty_data(slot: H2UpSlot&, s_idx: i32, stream_id: u32, end_stream: bool) -> i64, bool {
    if !end_stream {
        return 0, true;
    }
    if s_idx >= 0 && s_idx < 128 && slot.stream_expected_cl[s_idx] >= 0 {
        guard slot.stream_tx_bytes[s_idx] == slot.stream_expected_cl[s_idx] else {
            return 0, false;
        }
    }
    let avail_wire = goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len);
    guard avail_wire >= rfc::H2_FRAME_HEADER_LEN else {
        return 0, false;
    }
    guard emit_up_frame(slot, rfc::H2_FRAME_DATA, rfc::H2_FLAG_END_STREAM, stream_id, "") else {
        return 0, false;
    }
    finish_up_local_end(slot, s_idx, stream_id);
    return 0, true;
}

fn flush_up_data_chunks(
    slot:       H2UpSlot&,
    s_idx:      i32,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
    to_send:    i64,
) -> i64 {
    var sent: i64 = 0;
    let limit = min(to_send, data.len);
    let max_frame = slot.peer_max_frame_size as i64;
    guard max_frame > 0 else { return 0; }
    while sent >= 0 && sent < limit {
        let chunk_len = min(limit - sent, max_frame);
        let next_sent = sent + chunk_len;
        guard chunk_len > 0 && next_sent >= sent && next_sent <= data.len else { break; }
        let is_final = end_stream && (next_sent == data.len);
        let flags: u8 = if is_final { rfc::H2_FLAG_END_STREAM } else { 0 };
        guard emit_up_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, data[sent..next_sent]) else {
            break;
        }
        sent = next_sent;
    }
    if sent > 0 {
        slot.conn.conn_send_window = goose_core::sub_sat_i64(slot.conn.conn_send_window, sent);
        if s_idx >= 0 && s_idx < slot.conn.streams.len {
            slot.conn.streams[s_idx].send_window = goose_core::sub_sat_i64(slot.conn.streams[s_idx].send_window, sent);
        }
        if end_stream && sent == data.len {
            finish_up_local_end(slot, s_idx, stream_id);
        }
    }
    return sent;
}

// RFC 9113 Section 6.1: DATA - stream outbound chunks bounded by connection and stream send windows.
fn h2_upstream_send_data(
    sess:       H2UpstreamSession&,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return 0, false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    let s_idx, ok_st = can_send_on_up_stream(slot, stream_id);
    guard ok_st else {
        return 0, false;
    }
    if data.len == 0 {
        return send_up_empty_data(slot, s_idx, stream_id, end_stream);
    }
    if s_idx >= 0 && s_idx < 128 && slot.stream_expected_cl[s_idx] >= 0 {
        let exp_cl = slot.stream_expected_cl[s_idx];
        let next_total = goose_core::add_sat_i64(slot.stream_tx_bytes[s_idx], data.len);
        guard next_total <= exp_cl && (!end_stream || next_total == exp_cl) else {
            return 0, false;
        }
    }
    let avail_wire = goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len);
    if avail_wire <= rfc::H2_FRAME_HEADER_LEN {
        return 0, true;
    }
    let win_quota = http2::compute_stream_send_quota(slot.conn, stream_id);
    let wire_quota = goose_core::sub_sat_i64(avail_wire, rfc::H2_FRAME_HEADER_LEN);
    let to_send = min(data.len, min(win_quota, wire_quota));
    if to_send == 0 {
        return 0, true;
    }
    let sent = flush_up_data_chunks(slot, s_idx, stream_id, data, end_stream, to_send);
    if sent > 0 && s_idx >= 0 && s_idx < 128 {
        slot.stream_tx_bytes[s_idx] = goose_core::add_sat_i64(slot.stream_tx_bytes[s_idx], sent);
    }
    return sent, true;
}

fn encode_up_trailers_block(
    enc:      http2::DynamicTable&,
    trailers: const http::HeaderMap&,
    max_list: i64,
    out:      u8[..65536]&,
) -> bool {
    var list_size: i64 = 0;
    let max_tbl = enc.current_max_size as i64;
    for &e in trailers.entries {
        let raw_name = http::entry_name(trailers, e);
        let val = http::entry_value(trailers, e);
        guard raw_name.len > 0 && raw_name.len <= 256 && raw_name[0] != ':' else {
            return false;
        }
        var low_buf: u8[..256] = [];
        raw_name.to_lower_ascii(low_buf);
        let low_name = low_buf[..];
        guard http2::validate_field_syntax(low_name, val) else {
            return false;
        }
        guard !h2_internal::is_forbidden_h2_trailer(low_name) && !rfc::is_disallowed_trailer_field(low_name) else {
            return false;
        }
        guard val.len <= max_list else {
            return false;
        }
        list_size += H2_UP_HEADER_OVERHEAD_I64 + low_name.len + val.len;
        guard list_size <= max_list else {
            return false;
        }
        let mode = if http::is_sensitive(e) || http::is_heuristic_sensitive_header(low_name) {
            http2::HpackIndexing.NeverIndexed
        } else {
            http2::select_hpack_indexing(low_name, val, max_tbl)
        };
        guard http2::encode_hpack_field(enc, out, low_name, val, mode, true) else {
            return false;
        }
    }
    return true;
}

// Encodes and queues trailing HEADERS(END_STREAM) on an open local stream.
fn h2_upstream_send_trailers(
    sess:      H2UpstreamSession&,
    stream_id: u32,
    trailers:  const http::HeaderMap&,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    let s_idx, ok_st = can_send_on_up_stream(slot, stream_id);
    guard ok_st else {
        return false;
    }
    if s_idx >= 0 && s_idx < 128 && slot.stream_expected_cl[s_idx] >= 0 {
        guard slot.stream_tx_bytes[s_idx] == slot.stream_expected_cl[s_idx] else {
            return false;
        }
    }
    let max_list: i64 = min(slot.peer_max_header_list_size, slot.cfg.max_header_list_size);
    let saved_enc = slot.hpack_enc;
    let saved_pending = slot.hpack_enc_pending_sz_update;
    let saved_min_sz = slot.hpack_enc_min_sz;
    let saved_wire = slot.wire_out.len;
    var hpack_buf: u8[..65536] = [];
    var committed = false;
    defer if !committed {
        slot.hpack_enc = saved_enc;
        slot.hpack_enc_pending_sz_update = saved_pending;
        slot.hpack_enc_min_sz = saved_min_sz;
        slot.wire_out.resize(saved_wire);
    };
    guard emit_up_hpack_table_updates(slot, hpack_buf) else {
        return false;
    }
    guard encode_up_trailers_block(slot.hpack_enc, trailers, max_list, hpack_buf) else {
        return false;
    }
    guard emit_up_header_fragments(slot, stream_id, hpack_buf[..], true) else {
        return false;
    }
    finish_up_local_end(slot, s_idx, stream_id);
    committed = true;
    return true;
}

// RFC 9113 Section 6.4: RST_STREAM - abruptly terminate a stream and track locally reset IDs.
fn h2_upstream_reset_stream(
    sess:       H2UpstreamSession&,
    stream_id:  u32,
    error_code: u32 = rfc::H2_ERR_CANCEL,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    guard !slot.protocol_failed && stream_id != 0 else {
        return false;
    }
    let s_idx, found = http2::find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else {
        return false;
    }
    guard slot.conn.streams[s_idx].state != http2::StreamState.Closed else {
        return false;
    }
    guard goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len) >= H2_UP_RST_WIRE_LEN else {
        return false;
    }
    var p: u8[..4] = [];
    p.append_u32_be(error_code);
    guard emit_up_frame(slot, rfc::H2_FRAME_RST_STREAM, 0, stream_id, p[..]) else {
        return false;
    }
    record_local_rst_sid(slot, stream_id);
    purge_up_stream_events_locked(slot, stream_id);
    close_and_reset_up_stream(slot, s_idx, stream_id);
    return true;
}

// RFC 9113 Section 6.7: PING - send an 8-byte opaque keep-alive / RTT probe.
fn h2_upstream_send_ping(sess: H2UpstreamSession&, opaque_data: const u8[:]) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    guard !slot.protocol_failed && opaque_data.len == H2_UP_PING_LEN else {
        return false;
    }
    guard goose_core::sub_sat_i64(slot.wire_out.cap, slot.wire_out.len) >= H2_UP_PING_WIRE_LEN else {
        return false;
    }
    return emit_up_frame(slot, rfc::H2_FRAME_PING, 0, 0, opaque_data);
}

// RFC 9113 Section 6.8: GOAWAY - signal graceful connection drain to upstream server.
fn h2_upstream_send_goaway(
    sess:       H2UpstreamSession&,
    error_code: u32 = rfc::H2_ERR_NO_ERROR,
) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    guard !slot.protocol_failed else {
        return false;
    }
    guard emit_up_goaway_wire(slot, error_code) else {
        return false;
    }
    slot.local_goaway_sent = true;
    return true;
}

// ---- Inbound Frame & HPACK Decoders ----------------------------------------

fn mark_new_header_sensitive(out: http::HeaderMap&, prev_len: i64, prev_cookie_len: i64) {
    if out.entries.len == 0 {
        return;
    }
    if out.entries.len > prev_len {
        let last_idx = goose_core::sub_sat_i64(out.entries.len, 1);
        guard last_idx >= 0 && last_idx < out.entries.len else {
            return;
        }
        out.entries[last_idx].flags |= http::HEADER_FLAG_SENSITIVE;
        return;
    }
    if http::get_header(out, "cookie").len > prev_cookie_len {
        for &e in out.entries {
            if http::entry_name(out, e) == "cookie" {
                e.flags |= http::HEADER_FLAG_SENSITIVE;
            }
        }
    }
}

// Decodes an HPACK field block into `pseudo` and `out`, preserving NeverIndexed (0x10) flags.
//
// Example:
//   src = [0x88, 0x10, 0x06, 'x','-','s','e','c','r',0x01,'v']
//   returns: H2_ERR_NO_ERROR with pseudo.status == 200 and HEADER_FLAG_SENSITIVE set
fn decode_hpack_to_map_sensitive(
    dt:         http2::DynamicTable&,
    src:        const u8[:],
    pseudo:     http2::PseudoHeaders&,
    out:        http::HeaderMap&,
    max_list:   u32,
    is_trailer: bool,
) -> u32 {
    http2::clear_pseudo_headers(pseudo);
    pseudo.is_trailer = is_trailer;
    var off: i64 = 0;
    let total_len = src.len;
    var updates_allowed = true;
    var update_count: u32 = 0;
    while off < total_len {
        let cur_off = off;
        guard cur_off >= 0 && cur_off < src.len else { break; }
        let rem = src[cur_off..];
        let is_never_idx = (rem[0] & H2_UP_HPACK_NEVER_INDEX_MASK) == H2_UP_HPACK_NEVER_INDEX_TAG;
        let prev_entries = out.entries.len;
        let prev_cookie_len = http::get_header(out, "cookie").len;
        let consumed, err = http2::decode_hpack_field_step_to_map(
            dt,
            rem,
            0,
            updates_allowed,
            update_count,
            pseudo,
            out,
            max_list,
            true,
        );
        if err != rfc::H2_ERR_NO_ERROR {
            return err;
        }
        guard consumed > 0 && consumed <= 0x7FFFFFFFFFFFFFFF else {
            return rfc::H2_ERR_COMPRESSION_ERROR;
        }
        let step = consumed as i64;
        guard step > 0 && step <= rem.len else {
            return rfc::H2_ERR_COMPRESSION_ERROR;
        }
        off = cur_off + step;
        if is_never_idx {
            mark_new_header_sensitive(out, prev_entries, prev_cookie_len);
        }
    }
    guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
        return rfc::H2_ERR_COMPRESSION_ERROR;
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn validate_up_resp_trailers(pseudo: const http2::PseudoHeaders&, hdrs: const http::HeaderMap&) -> bool {
    if pseudo.has_method || pseudo.has_scheme || pseudo.has_path || pseudo.has_authority || pseudo.has_status {
        return false;
    }
    for &e in hdrs.entries {
        let name = http::entry_name(hdrs, e);
        if h2_internal::is_forbidden_h2_trailer(name) || rfc::is_disallowed_trailer_field(name) {
            return false;
        }
    }
    return true;
}

fn apply_up_resp_content_length(
    slot:       H2UpSlot&,
    s_idx:      i32,
    status:     i32,
    hdr_idx:    i32,
    end_stream: bool,
) -> bool {
    guard s_idx >= 0 && s_idx < 128 && s_idx < slot.conn.streams.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    if slot.stream_is_head[s_idx] != 0 || status == 304 {
        return true;
    }
    guard hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let cl_hdr = http::get_header(g_h2_up_headers[hdr_idx].value.hdr, "content-length");
    if cl_hdr.len == 0 {
        return true;
    }
    let cl_val, ok_cl = cl_hdr.parse_i64_dec();
    guard ok_cl && cl_val >= 0 && !(end_stream && cl_val > 0) else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    slot.conn.streams[s_idx].declared_content_length = cl_val;
    return true;
}

fn emit_up_resp_trailers_event(
    slot:       H2UpSlot&,
    s_idx:      i32,
    sid:        u32,
    pseudo:     const http2::PseudoHeaders&,
    hdr_idx:    i32,
    end_stream: bool,
) -> bool {
    var transferred = false;
    defer if !transferred {
        recycle_up_hdr(hdr_idx);
    };
    guard hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    guard s_idx >= 0 && s_idx < slot.conn.streams.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    guard end_stream && validate_up_resp_trailers(pseudo, g_h2_up_headers[hdr_idx].value.hdr) else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let st .= slot.conn.streams[s_idx];
    guard st.declared_content_length < 0 || st.declared_content_length == st.received_data_bytes else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let ev_idx = alloc_up_event(H2UpstreamEventKind.ResponseTrailers, sid);
    guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let ev .= g_h2_up_events[ev_idx].value;
    ev.hdr_idx = hdr_idx;
    ev.end_stream = true;
    transferred = true;
    push_up_event(slot, ev_idx);
    h2_internal::apply_stream_end_remote(slot.conn, s_idx);
    let _, still_open = http2::find_stream_idx(slot.conn, sid);
    if !still_open {
        clear_up_stream_meta(slot, s_idx);
    }
    return true;
}

fn emit_up_resp_headers_event(
    slot:       H2UpSlot&,
    s_idx:      i32,
    sid:        u32,
    pseudo:     const http2::PseudoHeaders&,
    hdr_idx:    i32,
    end_stream: bool,
) -> bool {
    var transferred = false;
    defer if !transferred {
        recycle_up_hdr(hdr_idx);
    };
    guard s_idx >= 0 && s_idx < 128 && s_idx < slot.conn.streams.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    guard hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let st .= slot.conn.streams[s_idx];
    if st.headers_received {
        transferred = true;
        return emit_up_resp_trailers_event(slot, s_idx, sid, pseudo, hdr_idx, end_stream);
    }
    guard pseudo.has_status && pseudo.status >= 100 && pseudo.status <= 599 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let is_interim = pseudo.status < 200;
    if is_interim {
        if end_stream || slot.stream_interim_cnt[s_idx] >= 5
            || http::has_header(g_h2_up_headers[hdr_idx].value.hdr, "content-length") {
            return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        slot.stream_interim_cnt[s_idx] = slot.stream_interim_cnt[s_idx] + 1;
    } else {
        st.headers_received = true;
        st.status_code = pseudo.status;
        guard apply_up_resp_content_length(slot, s_idx, pseudo.status, hdr_idx, end_stream) else {
            return false;
        }
    }
    let ev_idx = alloc_up_event(H2UpstreamEventKind.ResponseHead, sid);
    guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let ev .= g_h2_up_events[ev_idx].value;
    ev.status_code = pseudo.status;
    ev.hdr_idx = hdr_idx;
    ev.end_stream = end_stream;
    transferred = true;
    push_up_event(slot, ev_idx);
    if !is_interim && end_stream {
        h2_internal::apply_stream_end_remote(slot.conn, s_idx);
        let _, still_open = http2::find_stream_idx(slot.conn, sid);
        if !still_open {
            clear_up_stream_meta(slot, s_idx);
        }
    }
    return true;
}

// Decodes accumulated header_accum bytes via HPACK and emits ResponseHead or ResponseTrailers.
//
// Example:
//   header_accum = [0x88], sid = 1, end_stream = true
//   returns: true with queued ResponseHead(status=200, end_stream=true)
fn decode_up_hpack_block(slot: H2UpSlot&, sid: u32, end_stream: bool) -> bool {
    let hdr_idx = alloc_up_hdr();
    guard hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len else {
        slot.header_accum.clear();
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    var hdr_owned = true;
    defer if hdr_owned {
        recycle_up_hdr(hdr_idx);
    };
    let s_idx_pre, found_pre = http2::find_stream_idx(slot.conn, sid);
    var is_trailer = false;
    if found_pre && s_idx_pre >= 0 && s_idx_pre < slot.conn.streams.len {
        is_trailer = slot.conn.streams[s_idx_pre].headers_received;
    }
    var pseudo = http2::PseudoHeaders { .. };
    guard hdr_idx >= 0 && hdr_idx < g_h2_up_headers.len else {
        slot.header_accum.clear();
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let dec_err = decode_hpack_to_map_sensitive(
        slot.hpack_dec,
        slot.header_accum[..],
        pseudo,
        g_h2_up_headers[hdr_idx].value.hdr,
        slot.cfg.max_header_list_size,
        is_trailer,
    );
    slot.header_accum.clear();
    if dec_err != rfc::H2_ERR_NO_ERROR {
        return fail_up_conn(slot, dec_err);
    }
    let s_idx, found = http2::find_stream_idx(slot.conn, sid);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else {
        if is_in_local_rst_ring(slot, sid) {
            return true;
        }
        return fail_up_conn(slot, rfc::H2_ERR_STREAM_CLOSED);
    }
    let st .= slot.conn.streams[s_idx];
    guard st.state == http2::StreamState.Open || st.state == http2::StreamState.HalfClosedLocal else {
        return fail_up_conn(slot, rfc::H2_ERR_STREAM_CLOSED);
    }
    hdr_owned = false;
    return emit_up_resp_headers_event(slot, s_idx, sid, pseudo, hdr_idx, end_stream);
}

fn handle_up_headers_or_cont(
    slot:    H2UpSlot&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
) -> bool {
    let sid = hdr.stream_id;
    guard sid != 0 && (sid & 1) == 1 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    var frag = payload;
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        guard sid <= slot.last_local_sid else {
            return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        let ex, ex_err = http2::extract_headers_frame_payload(hdr, payload);
        guard ex_err == rfc::H2_ERR_NO_ERROR else {
            return fail_up_conn(slot, ex_err);
        }
        frag = ex;
        slot.empty_data_streak = 0;
        slot.in_cont = true;
        slot.cont_stream_id = sid;
        slot.cont_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        slot.cont_count = 0;
        slot.header_accum.clear();
    } else {
        slot.cont_count = goose_core::add_sat_u32(slot.cont_count, 1);
        guard slot.cont_count <= http2::MAX_CONT_FRAMES_LIMIT else {
            return fail_up_conn(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
        }
    }
    guard slot.header_accum.try_append(frag) else {
        return fail_up_conn(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return true;
    }
    let end_stream = slot.cont_end_stream;
    slot.in_cont = false;
    slot.cont_stream_id = 0;
    slot.cont_end_stream = false;
    slot.cont_count = 0;
    return decode_up_hpack_block(slot, sid, end_stream);
}

fn emit_up_win_update(slot: H2UpSlot&, sid: u32, inc: u32) -> bool {
    var p: u8[..4] = [];
    p.append_u32_be(inc);
    return emit_up_frame(slot, rfc::H2_FRAME_WINDOW_UPDATE, 0, sid, p[..]);
}

// RFC 9113 Section 6.9: WINDOW_UPDATE - coalesce receive window updates above threshold.
fn replenish_up_recv_windows(
    slot:       H2UpSlot&,
    s_idx:      i32,
    sid:        u32,
    flow_len:   u32,
    end_stream: bool,
) -> bool {
    if flow_len == 0 {
        return true;
    }
    slot.conn.unclaimed_recv_window = goose_core::add_sat_i64(slot.conn.unclaimed_recv_window, flow_len);
    if slot.conn.unclaimed_recv_window >= H2_UP_MIN_REPLENISH {
        let conn_inc = min(slot.conn.unclaimed_recv_window, rfc::H2_MAX_WINDOW_SIZE);
        guard emit_up_win_update(slot, 0, conn_inc as u32) else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        slot.conn.conn_recv_window = goose_core::add_sat_i64(slot.conn.conn_recv_window, conn_inc);
        slot.conn.unclaimed_recv_window = goose_core::sub_sat_i64(slot.conn.unclaimed_recv_window, conn_inc);
    }
    guard !end_stream && s_idx >= 0 && s_idx < 128 else {
        return true;
    }
    guard slot.stream_unclaimed_id[s_idx] == sid else {
        return true;
    }
    let thresh = max(1, min(H2_UP_MIN_REPLENISH, (slot.cfg.initial_window_size as i64) >> 1));
    slot.stream_unclaimed_rx[s_idx] = goose_core::add_sat_i64(slot.stream_unclaimed_rx[s_idx], flow_len);
    guard slot.stream_unclaimed_rx[s_idx] >= thresh else {
        return true;
    }
    let st_inc = min(slot.stream_unclaimed_rx[s_idx], rfc::H2_MAX_WINDOW_SIZE);
    guard emit_up_win_update(slot, sid, st_inc as u32) else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    guard s_idx >= 0 && s_idx < slot.conn.streams.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let st .= slot.conn.streams[s_idx];
    st.recv_window = goose_core::add_sat_i64(st.recv_window, st_inc);
    slot.stream_unclaimed_rx[s_idx] = goose_core::sub_sat_i64(slot.stream_unclaimed_rx[s_idx], st_inc);
    return true;
}

fn handle_up_closed_rst_data(slot: H2UpSlot&, sid: u32, flow_len: u32) -> bool {
    if (sid & 1) == 0 || !h2_internal::is_closed_stream_id(slot.conn, sid) {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if !is_in_local_rst_ring(slot, sid) {
        return fail_up_conn(slot, rfc::H2_ERR_STREAM_CLOSED);
    }
    guard flow_len <= slot.conn.conn_recv_window else {
        return fail_up_conn(slot, rfc::H2_ERR_FLOW_CONTROL_ERROR);
    }
    slot.conn.conn_recv_window = goose_core::sub_sat_i64(slot.conn.conn_recv_window, flow_len);
    return replenish_up_recv_windows(slot, -1, sid, flow_len, true);
}

fn emit_up_data_events(
    slot:       H2UpSlot&,
    sid:        u32,
    data_bytes: const u8[:],
    end_stream: bool,
) -> bool {
    if data_bytes.len > 0 {
        let c_idx = alloc_up_chunk(data_bytes);
        guard c_idx != H2_UP_INVALID_IDX else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        let ev_idx = alloc_up_event(H2UpstreamEventKind.ResponseData, sid);
        guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
            recycle_up_chunk(c_idx);
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        let ev .= g_h2_up_events[ev_idx].value;
        ev.chunk_idx = c_idx;
        ev.end_stream = end_stream;
        push_up_event(slot, ev_idx);
    }
    if end_stream {
        let ev_end = alloc_up_event(H2UpstreamEventKind.ResponseEnd, sid);
        guard ev_end >= 0 && ev_end < g_h2_up_events.len else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        g_h2_up_events[ev_end].value.end_stream = true;
        push_up_event(slot, ev_end);
    }
    return true;
}

// Defense(h2-bodyless-data): Rejects upstream DATA frames on 204/205/304/1xx responses before
// queuing body events so the proxy cannot forward content for bodyless statuses.
fn validate_up_data_stream_state(
    slot:       H2UpSlot&,
    s_idx:      i32,
    data_len:   i64,
    end_stream: bool,
) -> bool {
    guard s_idx >= 0 && s_idx < 128 && s_idx < slot.conn.streams.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let st .= slot.conn.streams[s_idx];
    guard st.state == http2::StreamState.Open || st.state == http2::StreamState.HalfClosedLocal else {
        return fail_up_conn(slot, rfc::H2_ERR_STREAM_CLOSED);
    }
    guard st.headers_received && !(slot.stream_is_head[s_idx] != 0 && data_len > 0) else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let sc = st.status_code;
    guard sc != 204 && sc != 304 && !(sc >= 100 && sc < 200) &&
        !(sc == 205 && data_len > 0) else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    slot.empty_data_streak = if data_len == 0 && !end_stream {
        goose_core::add_sat_u32(slot.empty_data_streak, 1)
    } else {
        0
    };
    guard slot.empty_data_streak <= http2::MAX_EMPTY_FRAME_STREAK else {
        return fail_up_conn(slot, rfc::H2_ERR_ENHANCE_YOUR_CALM);
    }
    return true;
}

fn handle_up_data(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    let sid = hdr.stream_id;
    guard sid != 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let data_bytes, pad_err = http2::extract_padded_frame_payload(hdr, payload);
    guard pad_err == rfc::H2_ERR_NO_ERROR else {
        return fail_up_conn(slot, pad_err);
    }
    let end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    let s_idx, found = http2::find_stream_idx(slot.conn, sid);
    if !found || s_idx < 0 {
        return handle_up_closed_rst_data(slot, sid, hdr.length);
    }
    guard validate_up_data_stream_state(slot, s_idx, data_bytes.len, end_stream) else {
        return false;
    }
    let df_err = http2::on_data_frame_received(slot.conn, hdr, data_bytes.len as u32);
    guard df_err == rfc::H2_ERR_NO_ERROR else {
        return fail_up_conn(slot, df_err);
    }
    let _, still_open = http2::find_stream_idx(slot.conn, sid);
    let rep_idx = if still_open { s_idx } else { -1 };
    guard replenish_up_recv_windows(slot, rep_idx, sid, hdr.length, end_stream) else {
        return false;
    }
    if !still_open {
        clear_up_stream_meta(slot, s_idx);
    }
    return emit_up_data_events(slot, sid, data_bytes, end_stream);
}

fn apply_up_setting_pair(slot: H2UpSlot&, id: u16, val: u32) -> u32 {
    let err = http2::validate_settings_parameter(id, val, true);
    if err != rfc::H2_ERR_NO_ERROR {
        return err;
    }
    if id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let capped = min(val as u64, rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
        slot.hpack_enc.max_allowed_size = capped;
        let _ = http2::update_dynamic_table_max_size(slot.hpack_enc, capped);
        if !slot.hpack_enc_pending_sz_update || capped < slot.hpack_enc_min_sz {
            slot.hpack_enc_min_sz = capped;
        }
        slot.hpack_enc_pending_sz_update = true;
        slot.peer_header_table_size = capped as u32;
        return rfc::H2_ERR_NO_ERROR;
    }
    if id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        slot.peer_max_concurrent_streams = val;
        return rfc::H2_ERR_NO_ERROR;
    }
    if id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        return http2::apply_peer_initial_window_size_delta(slot.conn, val);
    }
    if id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        slot.peer_max_frame_size = val;
        return rfc::H2_ERR_NO_ERROR;
    }
    if id == rfc::H2_SETTING_MAX_HEADER_LIST_SIZE {
        slot.peer_max_header_list_size = val;
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn handle_up_settings(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    guard hdr.stream_id == 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
        guard payload.len == 0 else {
            return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
        }
        return true;
    }
    guard goose_core::rem_euclid_i64(payload.len, H2_UP_SETTINGS_PAIR_LEN) == 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    var rem = payload;
    while rem.len >= H2_UP_SETTINGS_PAIR_LEN {
        let pid = goose_core::read_be_u16(rem, 0);
        let pval = goose_core::read_be_u32(rem, 2);
        let err = apply_up_setting_pair(slot, pid, pval);
        if err != rfc::H2_ERR_NO_ERROR {
            return fail_up_conn(slot, err);
        }
        rem = rem[H2_UP_SETTINGS_PAIR_LEN..];
    }
    guard emit_up_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_ACK, 0, "") else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    return true;
}

fn handle_up_ping(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    guard hdr.stream_id == 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    guard payload.len == H2_UP_PING_LEN else {
        return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
        let ev_idx = alloc_up_event(H2UpstreamEventKind.PingAck, 0);
        guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        let ev .= g_h2_up_events[ev_idx].value;
        ev.opaque_data[..].copy_from(payload);
        push_up_event(slot, ev_idx);
        return true;
    }
    guard emit_up_frame(slot, rfc::H2_FRAME_PING, rfc::H2_FLAG_ACK, 0, payload) else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    return true;
}

fn handle_up_goaway(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    guard hdr.stream_id == 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    guard payload.len >= H2_UP_GOAWAY_LEN else {
        return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let last_sid = goose_core::read_be_u32(payload, 0) & rfc::H2_MAX_STREAM_ID;
    let err_code = goose_core::read_be_u32(payload, 4);
    guard rfc::validate_goaway_last_stream_id(last_sid, false) else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if slot.conn.goaway_received && last_sid > slot.conn.goaway_last_stream_id {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let ga_err = http2::apply_goaway(slot.conn, last_sid, err_code);
    guard ga_err == rfc::H2_ERR_NO_ERROR else {
        return fail_up_conn(slot, ga_err);
    }
    close_up_streams_above(slot, last_sid);
    let ev_idx = alloc_up_event(H2UpstreamEventKind.GoAway, 0);
    guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    let ev .= g_h2_up_events[ev_idx].value;
    ev.last_stream_id = last_sid;
    ev.error_code = err_code;
    push_up_event(slot, ev_idx);
    return true;
}

// RFC 9113 Section 6.4: RST_STREAM - reset an active stream and notify the caller via StreamReset.
fn rst_up_stream_with_event(slot: H2UpSlot&, s_idx: i32, sid: u32, err_code: u32) -> bool {
    var p: u8[..4] = [];
    p.append_u32_be(err_code);
    guard emit_up_frame(slot, rfc::H2_FRAME_RST_STREAM, 0, sid, p[..]) else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    record_local_rst_sid(slot, sid);
    close_and_reset_up_stream(slot, s_idx, sid);
    let ev_idx = alloc_up_event(H2UpstreamEventKind.StreamReset, sid);
    guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
        return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
    }
    g_h2_up_events[ev_idx].value.error_code = err_code;
    push_up_event(slot, ev_idx);
    return true;
}

// RFC 9113 Section 6.9: WINDOW_UPDATE - enforce flow-control increments and stream state rules.
fn handle_up_window_update(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    guard payload.len == H2_UP_ERR_LEN else {
        return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let sid = hdr.stream_id;
    let inc = goose_core::read_be_u32(payload, 0) & rfc::H2_MAX_STREAM_ID;
    let bad_target = sid != 0 && ((sid & 1) == 0 || http2::is_conn_error_on_window_update(slot.conn, sid));
    if inc == 0 {
        if sid == 0 || bad_target {
            return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        let s_idx, found = http2::find_stream_idx(slot.conn, sid);
        if found && s_idx >= 0 {
            return rst_up_stream_with_event(slot, s_idx, sid, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        return true;
    }
    if bad_target {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let wu_err = http2::apply_window_update(slot.conn, sid, inc);
    if wu_err == rfc::H2_ERR_NO_ERROR {
        return true;
    }
    if sid == 0 {
        return fail_up_conn(slot, wu_err);
    }
    let s_idx, found = http2::find_stream_idx(slot.conn, sid);
    if found && s_idx >= 0 {
        return rst_up_stream_with_event(slot, s_idx, sid, wu_err);
    }
    return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
}

fn handle_up_rst_stream(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    let sid = hdr.stream_id;
    guard sid != 0 else {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    guard payload.len == H2_UP_ERR_LEN else {
        return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
    }
    let err_code = goose_core::read_be_u32(payload, 0);
    let s_idx, found = http2::find_stream_idx(slot.conn, sid);
    if found && s_idx >= 0 {
        close_and_reset_up_stream(slot, s_idx, sid);
        let ev_idx = alloc_up_event(H2UpstreamEventKind.StreamReset, sid);
        guard ev_idx >= 0 && ev_idx < g_h2_up_events.len else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        g_h2_up_events[ev_idx].value.error_code = err_code;
        push_up_event(slot, ev_idx);
        return true;
    }
    if (sid & 1) == 0 || sid > slot.last_local_sid {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    return true;
}

fn dispatch_up_ctrl_frame(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        return handle_up_settings(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        return handle_up_ping(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        return handle_up_goaway(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        return handle_up_window_update(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        return handle_up_rst_stream(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY && (hdr.stream_id == 0 || payload.len != H2_UP_PRIORITY_LEN) {
        let p_err = if hdr.stream_id == 0 { rfc::H2_ERR_PROTOCOL_ERROR } else { rfc::H2_ERR_FRAME_SIZE_ERROR };
        return fail_up_conn(slot, p_err);
    }
    return true;
}

fn dispatch_up_frame(slot: H2UpSlot&, hdr: const http2::FrameHeader&, payload: const u8[:]) -> bool {
    if slot.in_cont && (hdr.frame_type != rfc::H2_FRAME_CONTINUATION || hdr.stream_id != slot.cont_stream_id) {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if !slot.in_cont && hdr.frame_type == rfc::H2_FRAME_CONTINUATION {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let rule_err = http2::validate_frame_header_rules(hdr, slot.conn.local_max_frame_size);
    guard rule_err == rfc::H2_ERR_NO_ERROR else {
        return fail_up_conn(slot, rule_err);
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return handle_up_data(slot, hdr, payload);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS || hdr.frame_type == rfc::H2_FRAME_CONTINUATION {
        return handle_up_headers_or_cont(slot, hdr, payload);
    }
    // RFC 9113 Section 6.6: PUSH_PROMISE - reject unsolicited server PUSH_PROMISE when ENABLE_PUSH = 0.
    if hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE {
        return fail_up_conn(slot, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    return dispatch_up_ctrl_frame(slot, hdr, payload);
}

fn drain_up_wire_in_frames(slot: H2UpSlot&) -> bool {
    var off: i64 = 0;
    var ok_all = true;
    loop {
        let cur = off;
        let hdr_end = cur + rfc::H2_FRAME_HEADER_LEN;
        guard cur >= 0 && hdr_end >= cur && hdr_end <= slot.wire_in.len else {
            break;
        }
        let fh, herr = http2::parse_frame_header(
            slot.wire_in[cur..hdr_end],
            slot.conn.local_max_frame_size,
        );
        if herr != rfc::H2_ERR_NO_ERROR {
            ok_all = fail_up_conn(slot, herr);
            break;
        }
        let flen = fh.length as i64;
        guard flen >= 0 else {
            break;
        }
        let frame_end = hdr_end + flen;
        guard hdr_end >= 0 && frame_end >= hdr_end && frame_end <= slot.wire_in.len else {
            break;
        }
        let payload = slot.wire_in[hdr_end..frame_end];
        off = frame_end;
        if !dispatch_up_frame(slot, fh, payload) {
            ok_all = false;
            break;
        }
    }
    if off > 0 {
        slot.wire_in.compact_wire_buffer(off);
    }
    return ok_all;
}

// Feeds incoming HTTP/2 server bytes (arbitrary chunking) into the upstream multiplexer.
fn h2_upstream_feed(sess: H2UpstreamSession&, wire_in: const u8[:]) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else {
        return false;
    }
    let slot .= g_h2_up_slots[slot_idx].value;
    guard !slot.protocol_failed else {
        return false;
    }
    var rem = wire_in;
    while rem.len > 0 {
        let space = slot.wire_in.cap - slot.wire_in.len;
        guard space > 0 else {
            return fail_up_conn(slot, rfc::H2_ERR_FRAME_SIZE_ERROR);
        }
        let take = min(rem.len, space);
        guard slot.wire_in.try_append(rem[..take]) else {
            return fail_up_conn(slot, rfc::H2_ERR_INTERNAL_ERROR);
        }
        rem = rem[take..];
        if !drain_up_wire_in_frames(slot) {
            return false;
        }
    }
    return !slot.protocol_failed;
}

// ---- Synchronized H2 Upstream Connection Pool & Full Exchange --------------

const H2_UP_POOL_CAP: i64 = 32;

struct H2UpstreamPoolEntry {
    in_use:         bool              = false,
    conn_id:        i32               = -1,
    created_at_ns:  i64               = 0,
    target_idx:     i32               = -1,
    sess:           H2UpstreamSession = H2UpstreamSession { .. },
    io_busy:        bool              = false,
    active_streams: i32               = 0,
}

struct H2UpstreamPool {
    entries: H2UpstreamPoolEntry[..32] = [],
}

fn find_h2_pool_entry(h2p: const H2UpstreamPool&, conn_id: i32) -> i64 {
    for &e, i in h2p.entries {
        if e.in_use && e.conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

inline fn try_reuse_h2_pool_entry(
    h2p:           H2UpstreamPool&,
    conn_id:       i32,
    created_at_ns: i64,
    out_sess:      H2UpstreamSession&,
) -> bool {
    let existing = find_h2_pool_entry(h2p, conn_id);
    guard existing >= 0 && existing < h2p.entries.len else { return false; }
    let ent .= h2p.entries[existing];
    if ent.created_at_ns == created_at_ns {
        guard !h2_upstream_is_draining(ent.sess) && h2_upstream_can_open_stream(ent.sess) else {
            return false;
        }
        ent.active_streams = min(goose_core::add_sat_i64(max(ent.active_streams, 0), 1), 2147483647) as i32;
        out_sess = ent.sess;
        return true;
    }
    if ent.active_streams <= 0 {
        h2_upstream_close(ent.sess);
        ent = H2UpstreamPoolEntry { .. };
    }
    return false;
}

inline fn insert_h2_pool_entry(
    h2p:  H2UpstreamPool&,
    pool: net::StreamPool&,
    rec:  H2UpstreamPoolEntry,
) -> bool {
    for &slot in h2p.entries {
        if !slot.in_use {
            slot = rec;
            return true;
        }
    }
    if h2p.entries.len < h2p.entries.cap {
        let _ = h2p.entries.try_push(rec);
        return true;
    }
    for &slot in h2p.entries {
        if slot.active_streams <= 0 {
            let old_cid = slot.conn_id;
            h2_upstream_close(slot.sess);
            slot = rec;
            if old_cid > 0 && old_cid != rec.conn_id {
                pool.close_pooled_connection(old_cid);
            }
            return true;
        }
    }
    return false;
}

fn h2_pool_bind_or_acquire(
    h2p:           H2UpstreamPool&,
    pool:          net::StreamPool&,
    conn_id:       i32,
    created_at_ns: i64,
    target_idx:    i32,
    cfg:           const H2UpstreamConfig&,
) -> H2UpstreamSession, bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let existing = find_h2_pool_entry(h2p, conn_id);
    if existing >= 0 && existing < h2p.entries.len {
        let ent .= h2p.entries[existing];
        if ent.created_at_ns == created_at_ns &&
            (h2_upstream_is_draining(ent.sess) || !h2_upstream_can_open_stream(ent.sess)) {
            return H2UpstreamSession { .. }, false;
        }
    }
    var reused = H2UpstreamSession { .. };
    if try_reuse_h2_pool_entry(h2p, conn_id, created_at_ns, reused) {
        return reused, true;
    }
    var sess = h2_upstream_open(cfg);
    guard sess.slot_idx >= 0 && sess.generation != 0 else {
        return H2UpstreamSession { .. }, false;
    }
    let rec = H2UpstreamPoolEntry {
        in_use:         true,
        conn_id:        conn_id,
        created_at_ns:  created_at_ns,
        target_idx:     target_idx,
        sess:           sess,
        io_busy:        false,
        active_streams: 1,
    };
    if insert_h2_pool_entry(h2p, pool, rec) {
        return sess, true;
    }
    h2_upstream_close(sess);
    return H2UpstreamSession { .. }, false;
}

fn h2_pool_has_active_streams(h2p: const H2UpstreamPool&, conn_id: i32) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let idx = find_h2_pool_entry(h2p, conn_id);
    guard idx >= 0 && idx < h2p.entries.len else { return false; }
    return h2p.entries[idx].in_use && h2p.entries[idx].active_streams > 0;
}

fn h2_pool_release_stream(h2p: H2UpstreamPool&, conn_id: i32, draining_or_failed: bool) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let idx = find_h2_pool_entry(h2p, conn_id);
    guard idx >= 0 && idx < h2p.entries.len else { return; }
    let ent .= h2p.entries[idx];
    if ent.active_streams > 0 {
        ent.active_streams -= 1;
    }
    if draining_or_failed {
        if ent.active_streams == 0 {
            h2_upstream_close(ent.sess);
            ent = H2UpstreamPoolEntry { .. };
        } else {
            let s_idx = resolve_up_slot_idx(ent.sess);
            if s_idx >= 0 && s_idx < g_h2_up_slots.len {
                g_h2_up_slots[s_idx].value.local_goaway_sent = true;
            }
        }
    }
}

fn h2_pool_close_conn(h2p: H2UpstreamPool&, conn_id: i32) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let idx = find_h2_pool_entry(h2p, conn_id);
    guard idx >= 0 && idx < h2p.entries.len else { return; }
    h2_upstream_close(h2p.entries[idx].sess);
    if idx < h2p.entries.len {
        h2p.entries[idx] = H2UpstreamPoolEntry { .. };
    }
}

fn h2_pool_drain(h2p: H2UpstreamPool&) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for &ent in h2p.entries {
        if ent.in_use {
            h2_upstream_close(ent.sess);
        }
    }
    h2p.entries.clear();
}

fn h2_pool_try_begin_io(h2p: H2UpstreamPool&, conn_id: i32) -> bool {
    guard conn_id > 0 else { return true; }
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let idx = find_h2_pool_entry(h2p, conn_id);
    guard idx >= 0 && idx < h2p.entries.len else { return true; }
    guard !h2p.entries[idx].io_busy else { return false; }
    h2p.entries[idx].io_busy = true;
    return true;
}

fn h2_pool_end_io(h2p: H2UpstreamPool&, conn_id: i32) {
    guard conn_id > 0 else { return; }
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let idx = find_h2_pool_entry(h2p, conn_id);
    guard idx >= 0 && idx < h2p.entries.len else { return; }
    h2p.entries[idx].io_busy = false;
}

fn h2_send_all_transport(trans: net::Transport&, data: const u8[:], deadline_ms: i64) -> bool {
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        let now_ms = proxy_internal::current_monotonic_ms();
        guard deadline_ms <= 0 || now_ms < deadline_ms else { return false; }
        let n = trans.send(data[off..]);
        if n > 0 {
            let step = min(n as i64, data.len - off);
            off += step;
            continue;
        }
        guard n == -2 else { return false; }
        sleep_ms(1);
    }
    return true;
}

fn h2_pump_transport_step(
    h2p:          H2UpstreamPool&,
    conn_id:      i32,
    sess:         H2UpstreamSession&,
    trans:        net::Transport&,
    scratch_wire: u8[>..]&,
    deadline_ms:  i64,
) -> bool {
    if !h2_pool_try_begin_io(h2p, conn_id) {
        sleep_ms(1);
        return !h2_upstream_is_draining(sess);
    }
    defer h2_pool_end_io(h2p, conn_id);
    scratch_wire.clear();
    if h2_upstream_drain_wire(sess, scratch_wire) > 0 {
        guard h2_send_all_transport(trans, scratch_wire[..], deadline_ms) else { return false; }
    }
    let now_ms = proxy_internal::current_monotonic_ms();
    guard deadline_ms <= 0 || now_ms < deadline_ms else { return false; }
    let rem_ms = max(goose_core::sub_sat_i64(deadline_ms, now_ms), 1);
    let step_tmo = min(rem_ms, 25) as u32;
    var rx_buf: u8[16384] = [0; 16384];
    let recvd = trans.recv_slice(rx_buf[..], step_tmo);
    if recvd == -2 {
        return true;
    }
    guard recvd > 0 && recvd <= rx_buf.len else { return false; }
    guard h2_upstream_feed(sess, rx_buf[..recvd]) else { return false; }
    scratch_wire.clear();
    if h2_upstream_drain_wire(sess, scratch_wire) > 0 {
        guard h2_send_all_transport(trans, scratch_wire[..], deadline_ms) else { return false; }
    }
    return true;
}

fn h2_apply_resp_head_event(
    ev:           const H2UpstreamEvent&,
    proxy_cfg:    const Config&,
    target_host:  const u8[:],
    out_upstream: UpstreamResponse&,
) -> bool {
    if ev.status_code == rfc::STATUS_EARLY_HINTS {
        let tmp_resp = http::Response { status_code: 103, headers: ev.headers, .. };
        capture_upstream_early_hints(tmp_resp, out_upstream);
        if out_upstream.has_early_hints {
            out_upstream.resp.early_hints = out_upstream.early_hints;
        }
        return true;
    }
    if ev.status_code < 200 {
        return true;
    }
    out_upstream.resp.status_code = ev.status_code;
    let _ = out_upstream.resp.protocol.try_set("HTTP/2");
    var filtered_hdrs = http::HeaderMap { .. };
    var loc_buf: u8[..512] = [];
    guard process_and_filter_upstream_response_headers(
        ev.headers,
        proxy_cfg.backend_url_prefix[..],
        proxy_cfg.public_url_prefix[..],
        filtered_hdrs,
        loc_buf,
        out_upstream.accel,
        proxy_cfg.forward_cache_groups,
    ) else { return false; }
    out_upstream.resp.headers = filtered_hdrs;
    var ps_entry = http::ProxyStatusEntry { received_status: ev.status_code, .. };
    let _ = ps_entry.proxy_name.try_set(proxy_cfg.via_pseudonym[..]);
    let _ = ps_entry.next_hop.try_set(target_host);
    var ps_buf: u8[..256] = [];
    http::format_proxy_status(ps_entry, ps_buf);
    out_upstream.resp.set_header("Proxy-Status", ps_buf[..]);
    return true;
}

fn h2_send_request_body_loop(
    h2p:          H2UpstreamPool&,
    conn_id:      i32,
    sess:         H2UpstreamSession&,
    sid:          u32,
    trans:        net::Transport&,
    body:         const u8[:],
    scratch_wire: u8[>..]&,
    deadline_ms:  i64,
) -> bool {
    let body_n = body.len;
    var body_sent: i64 = 0;
    while body_sent >= 0 && body_sent < body_n {
        let now_ms = proxy_internal::current_monotonic_ms();
        guard deadline_ms <= 0 || now_ms < deadline_ms else { return false; }
        let sent, ok_d = h2_upstream_send_data(sess, sid, body[body_sent..], true);
        guard ok_d else { return false; }
        body_sent += sent;
        if h2_pool_try_begin_io(h2p, conn_id) {
            scratch_wire.clear();
            let drained = h2_upstream_drain_wire(sess, scratch_wire);
            let ok_tx = drained == 0 || h2_send_all_transport(trans, scratch_wire[..], deadline_ms);
            h2_pool_end_io(h2p, conn_id);
            guard ok_tx else { return false; }
        }
        if sent == 0 && body_sent < body.len {
            guard h2_pump_transport_step(h2p, conn_id, sess, trans, scratch_wire, deadline_ms) else {
                return false;
            }
        }
    }
    if h2_pool_try_begin_io(h2p, conn_id) {
        scratch_wire.clear();
        let drained = h2_upstream_drain_wire(sess, scratch_wire);
        let ok_tx = drained == 0 || h2_send_all_transport(trans, scratch_wire[..], deadline_ms);
        h2_pool_end_io(h2p, conn_id);
        guard ok_tx else { return false; }
    }
    return true;
}

fn h2_copy_response_trailers(src: const http::HeaderMap&, out_resp: http::Response&) {
    for &entry in src.entries {
        let name = http::entry_name(src, entry);
        let val = http::entry_value(src, entry);
        out_resp.add_trailer(name, val);
    }
}

fn h2_consume_stream_event(
    ev:           const H2UpstreamEvent&,
    proxy_cfg:    const Config&,
    target_host:  const u8[:],
    out_upstream: UpstreamResponse&,
    got_head:     bool&,
    got_end:      bool&,
) -> bool {
    if ev.kind == H2UpstreamEventKind.ResponseHead {
        guard h2_apply_resp_head_event(ev, proxy_cfg, target_host, out_upstream) else { return false; }
        if ev.status_code >= 200 {
            got_head = true;
            if ev.end_stream { got_end = true; }
        }
        return true;
    }
    if ev.kind == H2UpstreamEventKind.ResponseData {
        let max_b = proxy_cfg.max_buffered_body_bytes;
        let next_len = goose_core::add_sat_i64(out_upstream.resp.body.len, ev.data.len);
        guard max_b <= 0 || next_len <= max_b else {
            out_upstream.resp.body_limit_exceeded = true;
            return false;
        }
        out_upstream.resp.body.append(ev.data);
        if ev.end_stream { got_end = true; }
        return true;
    }
    if ev.kind == H2UpstreamEventKind.ResponseTrailers {
        h2_copy_response_trailers(ev.headers, out_upstream.resp);
        got_end = true;
        return true;
    }
    if ev.kind == H2UpstreamEventKind.ResponseEnd {
        got_end = true;
        return true;
    }
    return ev.kind == H2UpstreamEventKind.PingAck || ev.kind == H2UpstreamEventKind.None;
}

inline fn is_up_stream_closed_or_missing(sess: const H2UpstreamSession&, stream_id: u32) -> bool {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    let slot_idx = resolve_up_slot_idx(sess);
    guard slot_idx >= 0 && slot_idx < g_h2_up_slots.len else { return true; }
    let slot .= g_h2_up_slots[slot_idx].value;
    let s_idx, found = http2::find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else { return true; }
    return slot.conn.streams[s_idx].state == http2::StreamState.Closed;
}

fn h2_cancel_stream_or_flush(
    h2p:          H2UpstreamPool&,
    conn_id:      i32,
    sess:         H2UpstreamSession&,
    sid:          u32,
    trans:        net::Transport&,
    scratch_wire: u8[>..]&,
    deadline_ms:  i64,
) -> bool {
    if h2_upstream_reset_stream(sess, sid, rfc::H2_ERR_CANCEL) || is_up_stream_closed_or_missing(sess, sid) {
        return true;
    }
    guard h2_pool_try_begin_io(h2p, conn_id) else { return false; }
    scratch_wire.clear();
    let drained = h2_upstream_drain_wire(sess, scratch_wire);
    let ok_tx = drained == 0 || h2_send_all_transport(trans, scratch_wire[..], deadline_ms);
    h2_pool_end_io(h2p, conn_id);
    guard ok_tx else { return false; }
    return h2_upstream_reset_stream(sess, sid, rfc::H2_ERR_CANCEL) ||
        is_up_stream_closed_or_missing(sess, sid);
}

fn h2_receive_response_loop(
    h2p:          H2UpstreamPool&,
    conn_id:      i32,
    sess:         H2UpstreamSession&,
    sid:          u32,
    trans:        net::Transport&,
    proxy_cfg:    const Config&,
    target_host:  const u8[:],
    out_upstream: UpstreamResponse&,
    scratch_wire: u8[>..]&,
    deadline_ms:  i64,
) -> WireReuse, bool {
    defer h2_upstream_purge_stream_events(sess, sid);
    var got_head = false;
    var got_end = false;
    var ev = H2UpstreamEvent { .. };
    var ev_data_buf: u8[16384] = [0; 16384];
    while !got_end {
        if !h2_upstream_poll_stream_event(sess, sid, ev, ev_data_buf) {
            guard h2_pump_transport_step(h2p, conn_id, sess, trans, scratch_wire, deadline_ms) else {
                let _ = h2_upstream_reset_stream(sess, sid, rfc::H2_ERR_CANCEL);
                return WireReuse.Close, false;
            }
            continue;
        }
        guard h2_consume_stream_event(ev, proxy_cfg, target_host, out_upstream, got_head, got_end) else {
            let cancelled = h2_cancel_stream_or_flush(
                h2p, conn_id, sess, sid, trans, scratch_wire, deadline_ms,
            );
            let reuse_err = if !cancelled || h2_upstream_is_draining(sess) {
                WireReuse.Close
            } else {
                WireReuse.KeepAlive
            };
            return reuse_err, false;
        }
    }
    guard got_head else { return WireReuse.Close, false; }
    let reuse = if !h2_upstream_is_draining(sess) { WireReuse.KeepAlive } else { WireReuse.Close };
    return reuse, true;
}

struct H2UpstreamReqMeta {
    method:      const u8[:] = "",
    scheme:      const u8[:] = "",
    authority:   const u8[:] = "",
    path:        const u8[:] = "",
    client_ip:   const u8[:] = "",
    body:        const u8[:] = "",
    target_host: const u8[:] = "",
    timeout_ms:  u32         = 0,
}

// Executes a full HTTP/2 upstream exchange (multiplexed over `sess`) and populates `out_upstream`.
fn h2_upstream_execute_exchange(
    h2p:          H2UpstreamPool&,
    conn_id:      i32,
    sess:         H2UpstreamSession&,
    trans:        net::Transport&,
    req_meta:     const H2UpstreamReqMeta&,
    in_headers:   const http::HeaderMap&,
    proxy_cfg:    const Config&,
    out_upstream: UpstreamResponse&,
) -> WireReuse, bool {
    http::reset_response(out_upstream.resp);
    out_upstream.resp.status_code = 0;
    out_upstream.early_hints = http::EarlyHintsResponse { .. };
    out_upstream.has_early_hints = false;
    out_upstream.accel = UpstreamAccelControl { .. };

    if http::has_header(in_headers, "content-length") {
        let parsed_cl, ok_cl = http::validate_content_length_value(http::get_header(in_headers, "content-length"));
        guard ok_cl && parsed_cl == req_meta.body.len else {
            return WireReuse.Close, false;
        }
    }
    let end_mode = if req_meta.body.len == 0 {
        H2UpstreamStreamEnd.EndStream
    } else {
        H2UpstreamStreamEnd.OpenBody
    };
    let sid, ok_open = h2_upstream_open_stream(
        sess, req_meta.method, req_meta.scheme, req_meta.authority, req_meta.path,
        in_headers, req_meta.client_ip, end_mode, H2UpstreamHeaderFilter.ApplyProxyFilters,
    );
    guard ok_open && sid > 0 else {
        return WireReuse.Close, false;
    }

    var scratch_wire: u8[>..] = [];
    let deadline_ms = goose_core::add_sat_i64(
        proxy_internal::current_monotonic_ms(),
        max(req_meta.timeout_ms as i64, 1),
    );
    guard h2_send_request_body_loop(
        h2p, conn_id, sess, sid, trans, req_meta.body, scratch_wire, deadline_ms,
    ) else {
        let _ = h2_upstream_reset_stream(sess, sid, rfc::H2_ERR_CANCEL);
        return WireReuse.Close, false;
    }

    return h2_receive_response_loop(
        h2p, conn_id, sess, sid, trans, proxy_cfg, req_meta.target_host, out_upstream, scratch_wire, deadline_ms,
    );
}
